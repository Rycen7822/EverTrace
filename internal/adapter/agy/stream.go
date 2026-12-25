package agy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"evertrace/internal/adapter"
	"evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/jsonscan"
	"evertrace/internal/model"
	"evertrace/internal/security"
)

const (
	defaultStreamBufBytes = 64 * 1024
	defaultDirectLineCap  = 64 * 1024
	maxStreamNestingDepth = jsonscan.MaxNestingDepth
)

// StreamOptions configures zero-DOM streaming traversal of an AGY JSONL transcript.
type StreamOptions struct {
	// MaxSurfaceBytes caps emitted sanitized surfaces (defaults to 16 KiB).
	MaxSurfaceBytes int
	// DirectLineCap is the threshold below which lines use the fast reusable
	// buffer path instead of the byte-by-byte wire-skipping streaming parser
	// (defaults to 64 KiB).
	DirectLineCap int
	// BuildSurface enables sanitized bounded surface generation for
	// SurfaceEligible records.
	BuildSurface bool
	// ProtectFn optionally redacts raw bytes (e.g. security.Protect) before
	// surface sanitization.
	ProtectFn func([]byte) []byte
	// SkipIncompleteEOF suppresses invoking callback for a trailing
	// newline-less partial record at EOF.
	SkipIncompleteEOF bool
}

// StreamedRecord is one streamed AGY JSONL record produced with bounded memory.
type StreamedRecord struct {
	StartOffset    int64
	EndOffset      int64
	RecordIdentity string
	Classified     adapter.ClassifiedRecord
	Surface        []byte
	SurfaceChanged bool
	IncompleteEOF  bool
}

// StreamTranscriptFile opens an AGY transcript file read-only and streams it
// with bounded memory via StreamTranscript.
func StreamTranscriptFile(path string, opts StreamOptions, fn func(StreamedRecord) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return StreamTranscript(f, opts, fn)
}

// StreamTranscript streams an AGY `transcript.jsonl` from r with O(1) auxiliary
// memory regardless of line or file size (handling 5 MB `media`, 2 MB `thinking`,
// `step_index` rewinds, corrupt lines, and >16 MiB newline-less appends safely).
func StreamTranscript(r io.Reader, opts StreamOptions, fn func(StreamedRecord) error) error {
	if opts.MaxSurfaceBytes <= 0 {
		opts.MaxSurfaceBytes = model.MaxEvidenceSurfaceBytes
	}
	if opts.DirectLineCap <= 0 {
		opts.DirectLineCap = defaultDirectLineCap
	}

	br := bufio.NewReaderSize(r, defaultStreamBufBytes)
	lineBuf := make([]byte, 0, min(opts.DirectLineCap, defaultStreamBufBytes))
	var offset int64

	for {
		lineStart := offset
		lineBuf = lineBuf[:0]
		hitCap := false
		sawNewline := false

		for {
			frag, err := br.ReadSlice('\n')
			if err == nil {
				sawNewline = true
				offset += int64(len(frag))
				if len(lineBuf)+len(frag) > opts.DirectLineCap {
					hitCap = true
					// Keep prefix in lineBuf and stream remaining frag bytes via reader.
					rec, rErr := parseHugeStreamedLine(
						bytes.NewReader(appendBytes2(lineBuf, frag)),
						lineStart,
						opts,
						true,
					)
					if rErr != nil {
						return rErr
					}
					if cbErr := fn(rec); cbErr != nil {
						return cbErr
					}
					break
				}
				lineBuf = append(lineBuf, frag...)
				break
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				if len(lineBuf)+len(frag) > opts.DirectLineCap {
					hitCap = true
					// Switch immediately to O(1)-memory streaming JSON parser over
					// (already buffered prefix + remaining bytes in br up to '\n' or EOF).
					lr := newLineLimitReader(lineBuf, frag, br)
					rec, rErr := parseHugeStreamedLine(lr, lineStart, opts, false)
					if rErr != nil {
						return rErr
					}
					offset = lineStart + lr.totalConsumed
					if rec.IncompleteEOF && opts.SkipIncompleteEOF {
						return nil
					}
					if cbErr := fn(rec); cbErr != nil {
						return cbErr
					}
					if rec.IncompleteEOF {
						return nil
					}
					break
				}
				offset += int64(len(frag))
				lineBuf = append(lineBuf, frag...)
				continue
			}
			if errors.Is(err, io.EOF) {
				offset += int64(len(frag))
				lineBuf = append(lineBuf, frag...)
				if len(lineBuf) == 0 {
					return nil
				}
				// Trailing partial record without '\n' at EOF.
				if opts.SkipIncompleteEOF {
					return nil
				}
				return fn(StreamedRecord{
					StartOffset:    lineStart,
					EndOffset:      offset,
					RecordIdentity: RecordIdentityForRange(lineStart, offset),
					IncompleteEOF:  true,
				})
			}
			return err
		}

		if hitCap {
			continue
		}
		if !sawNewline {
			return nil
		}

		// Normal line <= DirectLineCap (excluding trailing \n / \r\n).
		rawLine := trimLineEnding(lineBuf)
		rec := StreamedRecord{
			StartOffset:    lineStart,
			EndOffset:      offset,
			RecordIdentity: RecordIdentityForRange(lineStart, offset),
		}
		if len(bytes.TrimSpace(rawLine)) == 0 {
			continue
		}

		cls, cErr := ClassifyRecord(rawLine)
		if cErr != nil {
			rec.Classified = adapter.ClassifiedRecord{
				Role:              model.ObservationRoleOther,
				SourceRole:        model.SourceRoleImported,
				Unsupported:       true,
				UnsupportedReason: adapter.UnsupportedCorruptJSON,
				RecordIdentity:    rec.RecordIdentity,
				CorruptGap:        true,
			}
		} else {
			cls.RecordIdentity = rec.RecordIdentity
			rec.Classified = cls
			if opts.BuildSurface && cls.SurfaceEligible {
				protected := rawLine
				if opts.ProtectFn != nil {
					protected = opts.ProtectFn(rawLine)
				}
				surface, changed := SanitizeForSurface(protected, opts.MaxSurfaceBytes)
				if surface != nil {
					if !changed {
						// Copy out of reusable lineBuf before next iteration mutates it.
						cp := make([]byte, len(surface))
						copy(cp, surface)
						surface = cp
					}
					rec.Surface = surface
					rec.SurfaceChanged = changed
				}
			}
		}

		if cbErr := fn(rec); cbErr != nil {
			return cbErr
		}
	}
}

func appendBytes2(a, b []byte) []byte {
	out := make([]byte, len(a)+len(b))
	copy(out, a)
	copy(out[len(a):], b)
	return out
}

func trimLineEnding(line []byte) []byte {
	if len(line) > 0 && line[len(line)-1] == '\n' {
		line = line[:len(line)-1]
	}
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	return line
}

// lineLimitReader streams a single line (prefix1 + prefix2 + bytes from br up
// to and including '\n' or io.EOF) while tracking exact consumed byte length
// and whether a terminating '\n' was seen.
type lineLimitReader struct {
	prefix1       []byte
	prefix2       []byte
	br            *bufio.Reader
	sawNewline    bool
	hitEOF        bool
	totalConsumed int64
}

func newLineLimitReader(p1, p2 []byte, br *bufio.Reader) *lineLimitReader {
	// Make shallow copy of p1/p2 slices so br reads cannot alias p2 (from ReadSlice).
	c2 := make([]byte, len(p2))
	copy(c2, p2)
	return &lineLimitReader{
		prefix1: p1,
		prefix2: c2,
		br:      br,
	}
}

func (l *lineLimitReader) readByte() (byte, bool, error) {
	if len(l.prefix1) > 0 {
		b := l.prefix1[0]
		l.prefix1 = l.prefix1[1:]
		l.totalConsumed++
		if b == '\n' {
			l.sawNewline = true
			return 0, true, nil
		}
		return b, false, nil
	}
	if len(l.prefix2) > 0 {
		b := l.prefix2[0]
		l.prefix2 = l.prefix2[1:]
		l.totalConsumed++
		if b == '\n' {
			l.sawNewline = true
			return 0, true, nil
		}
		return b, false, nil
	}
	if l.sawNewline || l.hitEOF {
		return 0, true, nil
	}
	b, err := l.br.ReadByte()
	if err != nil {
		if errors.Is(err, io.EOF) {
			l.hitEOF = true
			return 0, true, nil
		}
		return 0, false, err
	}
	l.totalConsumed++
	if b == '\n' {
		l.sawNewline = true
		return 0, true, nil
	}
	return b, false, nil
}

// drainToLineEnd discards the remainder of the current line in O(1) memory.
func (l *lineLimitReader) drainToLineEnd() error {
	if len(l.prefix1) > 0 {
		if idx := bytes.IndexByte(l.prefix1, '\n'); idx >= 0 {
			l.totalConsumed += int64(idx + 1)
			l.prefix1 = nil
			l.prefix2 = nil
			l.sawNewline = true
			return nil
		}
		l.totalConsumed += int64(len(l.prefix1))
		l.prefix1 = nil
	}
	if len(l.prefix2) > 0 {
		if idx := bytes.IndexByte(l.prefix2, '\n'); idx >= 0 {
			l.totalConsumed += int64(idx + 1)
			l.prefix2 = nil
			l.sawNewline = true
			return nil
		}
		l.totalConsumed += int64(len(l.prefix2))
		l.prefix2 = nil
	}
	if l.sawNewline || l.hitEOF {
		return nil
	}
	for {
		frag, err := l.br.ReadSlice('\n')
		l.totalConsumed += int64(len(frag))
		if err == nil {
			l.sawNewline = true
			return nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			l.hitEOF = true
			return nil
		}
		return err
	}
}

// parseHugeStreamedLine parses a single oversized (>DirectLineCap) JSONL line
// directly from r with O(1) memory: skipping arbitrarily large `thinking`,
// `media`, or unknown fields straight off the wire without ever buffering them.
func parseHugeStreamedLine(
	src any,
	lineStart int64,
	opts StreamOptions,
	alreadyHasNewline bool,
) (StreamedRecord, error) {
	var lr *lineLimitReader
	switch v := src.(type) {
	case *lineLimitReader:
		lr = v
	case *bytes.Reader:
		br := bufio.NewReaderSize(v, 8192)
		lr = &lineLimitReader{br: br}
	default:
		return StreamedRecord{}, errors.New("agy: unsupported stream source")
	}

	p := streamJSONParser{
		lr:              lr,
		maxSurfaceBytes: opts.MaxSurfaceBytes,
	}
	parsed, ok, ioErr := p.parseTopObject()
	if ioErr != nil {
		return StreamedRecord{}, ioErr
	}
	// Ensure we consume through '\n' or EOF cleanly.
	if err := lr.drainToLineEnd(); err != nil {
		return StreamedRecord{}, err
	}

	endOffset := lineStart + lr.totalConsumed
	recID := RecordIdentityForRange(lineStart, endOffset)
	rec := StreamedRecord{
		StartOffset:    lineStart,
		EndOffset:      endOffset,
		RecordIdentity: recID,
	}

	if !alreadyHasNewline && !lr.sawNewline {
		rec.IncompleteEOF = true
		return rec, nil
	}

	if !ok || !parsed.hasType {
		rec.Classified = adapter.ClassifiedRecord{
			Role:              model.ObservationRoleOther,
			SourceRole:        model.SourceRoleImported,
			Unsupported:       true,
			UnsupportedReason: adapter.UnsupportedCorruptJSON,
			RecordIdentity:    recID,
			CorruptGap:        true,
		}
		return rec, nil
	}

	var eventTimeUS *int64
	var eventTimeProv *model.EventTimeProvenance
	if parsed.createdAt != "" {
		if ts, valid := codex.ParseSourceTime(parsed.createdAt); valid {
			t := ts.TimestampUs
			eventTimeUS = &t
			prov := model.EventTimeProvenance{
				Kind:             model.EventTimeSourceTimestamp,
				UTCOffsetSeconds: ts.Provenance.UTCOffsetSeconds,
				PrecisionUS:      ts.Provenance.PrecisionUs,
			}
			eventTimeProv = &prov
		}
	}

	userContent := parsed.content
	if parsed.recordType == "USER_INPUT" && parsed.hasContentStr && opts.ProtectFn != nil {
		userContent = string(opts.ProtectFn([]byte(userContent)))
	}

	cls := classifyFields(
		parsed.recordType,
		eventTimeUS,
		eventTimeProv,
		userContent,
		parsed.hasContentStr,
		parsed.contentHasNonWS,
		parsed.hasToolCalls,
		parsed.hasThinking,
		parsed.hasError,
	)
	cls.RecordIdentity = recID
	rec.Classified = cls

	if opts.BuildSurface && cls.SurfaceEligible {
		contentStr := parsed.content
		if opts.ProtectFn != nil && contentStr != "" {
			contentStr = string(opts.ProtectFn([]byte(contentStr)))
		}
		if parsed.recordType == "USER_INPUT" && parsed.hasContentStr {
			contentStr = NormalizeUserInput(contentStr)
		}
		errStr := parsed.errStr
		if opts.ProtectFn != nil && errStr != "" {
			errStr = string(opts.ProtectFn([]byte(errStr)))
		}

		// Build compact surface projection directly from bounded streamed fields.
		var rawCalls [][]byte
		for _, c := range parsed.toolCalls {
			if opts.ProtectFn != nil {
				c = opts.ProtectFn(c)
			}
			rawCalls = append(rawCalls, c)
		}

		surface, built := buildCompactFromStreamed(
			parsed.recordType,
			parsed.stepIndexRaw,
			parsed.source,
			parsed.status,
			parsed.createdAt,
			contentStr,
			parsed.contentTruncated,
			errStr,
			parsed.errTruncated,
			rawCalls,
			opts.MaxSurfaceBytes,
		)
		if built {
			rec.Surface = surface
			rec.SurfaceChanged = true
		}
	}

	return rec, nil
}

func buildCompactFromStreamed(
	recordType string,
	stepIndexRaw []byte,
	source, status, createdAt string,
	contentStr string,
	contentTruncated bool,
	errStr string,
	errTruncated bool,
	toolCalls [][]byte,
	maxBytes int,
) ([]byte, bool) {
	out := make(map[string]any, 8)
	out["type"] = recordType
	if isValidJSONNumberBytes(stepIndexRaw) {
		out["step_index"] = rawBytesJSON(stepIndexRaw)
	}
	if len(source) > 0 && len(source) <= 128 {
		out["source"] = source
	}
	if len(status) > 0 && len(status) <= 128 {
		out["status"] = status
	}
	if len(createdAt) > 0 && len(createdAt) <= 128 {
		out["created_at"] = createdAt
	}

	baseBytes, err := marshalCompactNoEscape(out)
	if err != nil || len(baseBytes) > maxBytes {
		return nil, false
	}
	outLen := len(baseBytes)
	baseLen := outLen

	hasContent := strings.TrimSpace(contentStr) != ""
	hasError := strings.TrimSpace(errStr) != ""
	hasToolCalls := len(toolCalls) > 0

	remAfterBase := maxBytes - baseLen
	errorBudget := 0
	if hasError {
		if hasContent || hasToolCalls {
			errorBudget = min(remAfterBase, 1024)
		} else {
			errorBudget = remAfterBase
		}
	}
	toolsBudget := 0
	if hasToolCalls {
		rem := max(remAfterBase-errorBudget, 0)
		if hasContent {
			toolsBudget = min(rem, 2048)
		} else {
			toolsBudget = rem
		}
	}

	if hasError {
		insertBoundedJSONString(out, &outLen, "error", errStr, errTruncated, baseLen+errorBudget)
	}
	if hasToolCalls {
		insertBoundedToolCalls(out, &outLen, toolCalls, min(outLen+toolsBudget, maxBytes))
	}
	if hasContent {
		insertBoundedJSONString(out, &outLen, "content", contentStr, contentTruncated, maxBytes)
	}
	finalBytes, err := marshalCompactNoEscape(out)
	if err != nil || len(finalBytes) > maxBytes {
		return nil, false
	}
	return finalBytes, true
}

type rawBytesJSON []byte

func (r rawBytesJSON) MarshalJSON() ([]byte, error) { return r, nil }

type streamedObject struct {
	recordType       string
	hasType          bool
	createdAt        string
	source           string
	status           string
	stepIndexRaw     []byte
	content          string
	hasContentStr    bool
	contentHasNonWS  bool
	contentTruncated bool
	errStr           string
	errTruncated     bool
	hasError         bool
	hasThinking      bool
	hasToolCalls     bool
	toolCalls        [][]byte
}

type streamJSONParser struct {
	lr              *lineLimitReader
	maxSurfaceBytes int
	hasPeek         bool
	peekByte        byte
	eof             bool
}

func (p *streamJSONParser) next() (byte, bool, error) {
	if p.hasPeek {
		p.hasPeek = false
		return p.peekByte, false, nil
	}
	if p.eof {
		return 0, true, nil
	}
	b, done, err := p.lr.readByte()
	if err != nil {
		return 0, false, err
	}
	if done {
		p.eof = true
		return 0, true, nil
	}
	return b, false, nil
}

func (p *streamJSONParser) peek() (byte, bool, error) {
	if p.hasPeek {
		return p.peekByte, false, nil
	}
	b, done, err := p.next()
	if err != nil || done {
		return 0, done, err
	}
	p.hasPeek = true
	p.peekByte = b
	return b, false, nil
}

func (p *streamJSONParser) skipWS() error {
	for {
		b, done, err := p.peek()
		if err != nil || done {
			return err
		}
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			_, _, _ = p.next()
			continue
		}
		return nil
	}
}

func (p *streamJSONParser) parseTopObject() (streamedObject, bool, error) {
	var out streamedObject
	if err := p.skipWS(); err != nil {
		return out, false, err
	}
	b, done, err := p.next()
	if err != nil || done || b != '{' {
		return out, false, err
	}
	expectComma := false
	for {
		if err := p.skipWS(); err != nil {
			return out, false, err
		}
		b, done, err := p.peek()
		if err != nil || done {
			return out, false, err
		}
		if b == '}' {
			_, _, _ = p.next()
			if err := p.skipWS(); err != nil {
				return out, false, err
			}
			_, eof, err := p.peek()
			if err != nil || !eof {
				return out, false, err
			}
			return out, true, nil
		}
		if expectComma {
			if b != ',' {
				return out, false, nil
			}
			_, _, _ = p.next()
			if err := p.skipWS(); err != nil {
				return out, false, err
			}
			nb, done, err := p.peek()
			if err != nil || done || nb == '}' {
				return out, false, err
			}
		}

		// Parse key bounded to 32 bytes (longest AGY known key is 10 bytes).
		key, keyTrunc, ok, err := p.readJSONString(32)
		if err != nil || !ok {
			return out, false, err
		}
		if err := p.skipWS(); err != nil {
			return out, false, err
		}
		colon, done, err := p.next()
		if err != nil || done || colon != ':' {
			return out, false, err
		}
		if err := p.skipWS(); err != nil {
			return out, false, err
		}

		tag := fieldOther
		if !keyTrunc {
			tag = classifyFieldName(key)
		}

		switch tag {
		case fieldType:
			val, trunc, isStr, ok, err := p.readOptString(128)
			if err != nil || !ok {
				return out, false, err
			}
			if isStr && !trunc {
				out.recordType = val
				out.hasType = true
			} else {
				out.recordType = ""
				out.hasType = false
			}
		case fieldCreatedAt:
			val, trunc, isStr, ok, err := p.readOptString(64)
			if err != nil || !ok {
				return out, false, err
			}
			if isStr && !trunc {
				out.createdAt = val
			} else {
				out.createdAt = ""
			}
		case fieldSource:
			val, trunc, isStr, ok, err := p.readOptString(128)
			if err != nil || !ok {
				return out, false, err
			}
			if isStr && !trunc {
				out.source = val
			} else {
				out.source = ""
			}
		case fieldStatus:
			val, trunc, isStr, ok, err := p.readOptString(128)
			if err != nil || !ok {
				return out, false, err
			}
			if isStr && !trunc {
				out.status = val
			} else {
				out.status = ""
			}
		case fieldStepIndex:
			num, ok, err := p.readOptNumber(64)
			if err != nil || !ok {
				return out, false, err
			}
			out.stepIndexRaw = num
		case fieldThinking:
			nonWS, ok, err := p.scanStringNonSpaceOrSkip()
			if err != nil || !ok {
				return out, false, err
			}
			out.hasThinking = nonWS
		case fieldMedia:
			ok, err := p.skipValue(0)
			if err != nil || !ok {
				return out, false, err
			}
		case fieldError:
			val, trunc, isStr, nonWS, ok, err := p.readOptStringTracked(p.maxSurfaceBytes + 64)
			if err != nil || !ok {
				return out, false, err
			}
			out.hasError = isStr && nonWS
			if isStr {
				out.errStr = val
				out.errTruncated = trunc
			} else {
				out.errStr = ""
				out.errTruncated = false
			}
		case fieldContent:
			// Capture bounded prefix sufficient for surface compaction (and USER_INPUT tag unwrapping).
			capBytes := p.maxSurfaceBytes + 64
			if capBytes < 32*1024 {
				capBytes = 32 * 1024
			}
			val, trunc, isStr, nonWS, ok, err := p.readOptStringTracked(capBytes)
			if err != nil || !ok {
				return out, false, err
			}
			out.hasContentStr = isStr
			out.contentHasNonWS = isStr && nonWS
			if isStr {
				out.content = val
				out.contentTruncated = trunc
			} else {
				out.content = ""
				out.contentTruncated = false
			}
		case fieldToolCalls:
			nonEmpty, calls, ok, err := p.readToolCallsBounded(16)
			if err != nil || !ok {
				return out, false, err
			}
			out.hasToolCalls = nonEmpty
			out.toolCalls = calls
		default:
			ok, err := p.skipValue(0)
			if err != nil || !ok {
				return out, false, err
			}
		}
		expectComma = true
	}
}

func (p *streamJSONParser) readOptString(maxBytes int) (val string, truncated, isStr, ok bool, err error) {
	b, done, err := p.peek()
	if err != nil || done {
		return "", false, false, false, err
	}
	if b != '"' {
		ok, err = p.skipValue(0)
		return "", false, false, ok, err
	}
	val, truncated, ok, err = p.readJSONString(maxBytes)
	return val, truncated, true, ok, err
}

func (p *streamJSONParser) readOptStringTracked(maxBytes int) (val string, truncated, isStr, nonWS, ok bool, err error) {
	b, done, err := p.peek()
	if err != nil || done {
		return "", false, false, false, false, err
	}
	if b != '"' {
		ok, err = p.skipValue(0)
		return "", false, false, false, ok, err
	}
	val, truncated, nonWS, ok, err = p.readJSONStringTracked(maxBytes)
	return val, truncated, true, nonWS, ok, err
}

func (p *streamJSONParser) scanStringNonSpaceOrSkip() (nonWS, ok bool, err error) {
	b, done, err := p.peek()
	if err != nil || done {
		return false, false, err
	}
	if b != '"' {
		ok, err = p.skipValue(0)
		return false, ok, err
	}
	_, _, nonWS, ok, err = p.readJSONStringTracked(0)
	return nonWS, ok, err
}

func (p *streamJSONParser) readOptNumber(maxBytes int) ([]byte, bool, error) {
	b, done, err := p.peek()
	if err != nil || done {
		return nil, false, err
	}
	if b != '-' && (b < '0' || b > '9') {
		ok, err := p.skipValue(0)
		return nil, ok, err
	}
	var buf []byte
	ok, err := p.scanNumber(&buf, maxBytes)
	return buf, ok, err
}

func (p *streamJSONParser) readJSONString(maxBytes int) (string, bool, bool, error) {
	s, trunc, _, ok, err := p.readJSONStringTracked(maxBytes)
	return s, trunc, ok, err
}

// readJSONStringTracked validates and decodes a JSON string directly off the
// stream, keeping at most maxBytes decoded bytes in RAM while draining the
// entire string (even 10+ MB) with strict RFC 8259 escape/UTF-8 validation.
func (p *streamJSONParser) readJSONStringTracked(maxBytes int) (string, bool, bool, bool, error) {
	b, done, err := p.next()
	if err != nil || done || b != '"' {
		return "", false, false, false, err
	}
	var sb strings.Builder
	truncated := false
	hasNonWS := false

	appendRune := func(r rune) {
		if !hasNonWS && !unicode.IsSpace(r) {
			hasNonWS = true
		}
		if maxBytes <= 0 || truncated {
			return
		}
		n := utf8.RuneLen(r)
		if n < 0 || sb.Len()+n > maxBytes {
			truncated = true
			return
		}
		sb.WriteRune(r)
	}

	var utf8Buf [4]byte
	for {
		c, done, err := p.next()
		if err != nil || done {
			return "", false, false, false, err
		}
		if c == '"' {
			return sb.String(), truncated, hasNonWS, true, nil
		}
		if c < 0x20 {
			return "", false, false, false, nil
		}
		if c == '\\' {
			esc, done, err := p.next()
			if err != nil || done {
				return "", false, false, false, err
			}
			switch esc {
			case '"':
				appendRune('"')
			case '\\':
				appendRune('\\')
			case '/':
				appendRune('/')
			case 'b':
				appendRune('\b')
			case 'f':
				appendRune('\f')
			case 'n':
				appendRune('\n')
			case 'r':
				appendRune('\r')
			case 't':
				appendRune('\t')
			case 'u':
				u1, ok, err := p.readHex4()
				if err != nil || !ok {
					return "", false, false, false, err
				}
				var r rune
				if utf16.IsSurrogate(rune(u1)) {
					if u1 >= 0xDC00 {
						return "", false, false, false, nil
					}
					bs, done, err := p.next()
					if err != nil || done || bs != '\\' {
						return "", false, false, false, err
					}
					uCh, done, err := p.next()
					if err != nil || done || uCh != 'u' {
						return "", false, false, false, err
					}
					u2, ok, err := p.readHex4()
					if err != nil || !ok || u2 < 0xDC00 || u2 > 0xDFFF {
						return "", false, false, false, err
					}
					r = utf16.DecodeRune(rune(u1), rune(u2))
				} else {
					r = rune(u1)
				}
				appendRune(r)
			default:
				return "", false, false, false, nil
			}
			continue
		}
		if c < utf8.RuneSelf {
			appendRune(rune(c))
			continue
		}
		// Multi-byte UTF-8 sequence.
		utf8Buf[0] = c
		var need int
		switch {
		case c&0xE0 == 0xC0:
			need = 2
		case c&0xF0 == 0xE0:
			need = 3
		case c&0xF8 == 0xF0:
			need = 4
		default:
			return "", false, false, false, nil
		}
		for i := 1; i < need; i++ {
			cb, done, err := p.next()
			if err != nil || done {
				return "", false, false, false, err
			}
			utf8Buf[i] = cb
		}
		r, sz := utf8.DecodeRune(utf8Buf[:need])
		if r == utf8.RuneError && sz == 1 || sz != need {
			return "", false, false, false, nil
		}
		appendRune(r)
	}
}

func (p *streamJSONParser) readHex4() (uint16, bool, error) {
	var v uint16
	for i := 0; i < 4; i++ {
		b, done, err := p.next()
		if err != nil || done {
			return 0, false, err
		}
		n, ok := hexNibble(b)
		if !ok {
			return 0, false, nil
		}
		v = (v << 4) | uint16(n)
	}
	return v, true, nil
}

func (p *streamJSONParser) readToolCallsBounded(maxCalls int) (nonEmpty bool, calls [][]byte, ok bool, err error) {
	b, done, err := p.peek()
	if err != nil || done {
		return false, nil, false, err
	}
	if b != '[' {
		ok, err = p.skipValue(0)
		return false, nil, ok, err
	}
	_, _, _ = p.next()
	expectComma := false
	for {
		if err := p.skipWS(); err != nil {
			return false, nil, false, err
		}
		b, done, err := p.peek()
		if err != nil || done {
			return false, nil, false, err
		}
		if b == ']' {
			_, _, _ = p.next()
			return nonEmpty, calls, true, nil
		}
		if expectComma {
			if b != ',' {
				return false, nil, false, nil
			}
			_, _, _ = p.next()
			if err := p.skipWS(); err != nil {
				return false, nil, false, err
			}
			nb, done, err := p.peek()
			if err != nil || done || nb == ']' {
				return false, nil, false, err
			}
		}
		nonEmpty = true
		if len(calls) < maxCalls {
			entry, ok, err := p.readSingleToolCall()
			if err != nil || !ok {
				return false, nil, false, err
			}
			if len(entry) > 0 {
				calls = append(calls, entry)
			}
		} else {
			ok, err := p.skipValue(1)
			if err != nil || !ok {
				return false, nil, false, err
			}
		}
		expectComma = true
	}
}

func (p *streamJSONParser) readSingleToolCall() ([]byte, bool, error) {
	b, done, err := p.peek()
	if err != nil || done {
		return nil, false, err
	}
	if b != '{' {
		ok, err := p.skipValue(1)
		return nil, ok, err
	}
	_, _, _ = p.next()
	var (
		name      string
		hasName   bool
		argsBytes []byte
		hasArgs   bool
	)
	expectComma := false
	for {
		if err := p.skipWS(); err != nil {
			return nil, false, err
		}
		b, done, err := p.peek()
		if err != nil || done {
			return nil, false, err
		}
		if b == '}' {
			_, _, _ = p.next()
			entry := make(map[string]any, 2)
			if hasName {
				entry["name"] = name
			}
			if hasArgs && len(argsBytes) <= 256 {
				entry["args"] = rawBytesJSON(argsBytes)
			}
			raw, err := marshalCompactNoEscape(entry)
			if err != nil {
				return nil, true, nil
			}
			return raw, true, nil
		}
		if expectComma {
			if b != ',' {
				return nil, false, nil
			}
			_, _, _ = p.next()
			if err := p.skipWS(); err != nil {
				return nil, false, err
			}
			nb, done, err := p.peek()
			if err != nil || done || nb == '}' {
				return nil, false, err
			}
		}
		k, kTrunc, ok, err := p.readJSONString(16)
		if err != nil || !ok {
			return nil, false, err
		}
		if err := p.skipWS(); err != nil {
			return nil, false, err
		}
		colon, done, err := p.next()
		if err != nil || done || colon != ':' {
			return nil, false, err
		}
		if err := p.skipWS(); err != nil {
			return nil, false, err
		}
		switch {
		case !kTrunc && k == "name":
			s, _, isStr, ok, err := p.readOptString(256)
			if err != nil || !ok {
				return nil, false, err
			}
			if isStr {
				name = s
				hasName = true
			}
		case !kTrunc && k == "args":
			var capBuf boundedBuf
			capBuf.limit = 256
			fit, ok, err := p.captureOrSkipValue(&capBuf, 2)
			if err != nil || !ok {
				return nil, false, err
			}
			if fit {
				argsBytes = capBuf.buf
				hasArgs = true
			} else {
				argsBytes = nil
				hasArgs = false
			}
		default:
			ok, err := p.skipValue(2)
			if err != nil || !ok {
				return nil, false, err
			}
		}
		expectComma = true
	}
}

// captureOrSkipValue validates and captures a JSON value compactly into bw if
// it fits within bw.limit; if it exceeds bw.limit, it cleanly skips the rest
// without allocating.
func (p *streamJSONParser) captureOrSkipValue(bw *boundedBuf, depth int) (fit, ok bool, err error) {
	if depth > maxStreamNestingDepth {
		return false, false, nil
	}
	b, done, err := p.peek()
	if err != nil || done {
		return false, false, err
	}
	switch b {
	case '"':
		s, trunc, ok, err := p.readJSONString(bw.limit)
		if err != nil || !ok {
			return false, false, err
		}
		if trunc {
			return false, true, nil
		}
		return bw.writeJSONString(s), true, nil
	case '{':
		_, _, _ = p.next()
		stillFit := bw.writeByte('{')
		expectComma := false
		for {
			if err := p.skipWS(); err != nil {
				return false, false, err
			}
			nb, done, err := p.peek()
			if err != nil || done {
				return false, false, err
			}
			if nb == '}' {
				_, _, _ = p.next()
				if stillFit {
					stillFit = bw.writeByte('}')
				}
				return stillFit, true, nil
			}
			if expectComma {
				if nb != ',' {
					return false, false, nil
				}
				_, _, _ = p.next()
				if err := p.skipWS(); err != nil {
					return false, false, err
				}
				ab, done, err := p.peek()
				if err != nil || done || ab == '}' {
					return false, false, err
				}
				if stillFit {
					stillFit = bw.writeByte(',')
				}
			}
			kLimit := 0
			if stillFit {
				kLimit = bw.limit
			}
			k, kTrunc, ok, err := p.readJSONString(kLimit)
			if err != nil || !ok {
				return false, false, err
			}
			if stillFit {
				stillFit = !kTrunc && bw.writeJSONString(k)
			}
			if err := p.skipWS(); err != nil {
				return false, false, err
			}
			colon, done, err := p.next()
			if err != nil || done || colon != ':' {
				return false, false, err
			}
			if stillFit {
				stillFit = bw.writeByte(':')
			}
			if err := p.skipWS(); err != nil {
				return false, false, err
			}
			if stillFit {
				vFit, ok, err := p.captureOrSkipValue(bw, depth+1)
				if err != nil || !ok {
					return false, false, err
				}
				stillFit = vFit
			} else {
				ok, err := p.skipValue(depth + 1)
				if err != nil || !ok {
					return false, false, err
				}
			}
			expectComma = true
		}
	case '[':
		_, _, _ = p.next()
		stillFit := bw.writeByte('[')
		expectComma := false
		for {
			if err := p.skipWS(); err != nil {
				return false, false, err
			}
			nb, done, err := p.peek()
			if err != nil || done {
				return false, false, err
			}
			if nb == ']' {
				_, _, _ = p.next()
				if stillFit {
					stillFit = bw.writeByte(']')
				}
				return stillFit, true, nil
			}
			if expectComma {
				if nb != ',' {
					return false, false, nil
				}
				_, _, _ = p.next()
				if err := p.skipWS(); err != nil {
					return false, false, err
				}
				ab, done, err := p.peek()
				if err != nil || done || ab == ']' {
					return false, false, err
				}
				if stillFit {
					stillFit = bw.writeByte(',')
				}
			}
			if stillFit {
				vFit, ok, err := p.captureOrSkipValue(bw, depth+1)
				if err != nil || !ok {
					return false, false, err
				}
				stillFit = vFit
			} else {
				ok, err := p.skipValue(depth + 1)
				if err != nil || !ok {
					return false, false, err
				}
			}
			expectComma = true
		}
	case 't':
		ok, err := p.expectLiteral("true")
		if err != nil || !ok {
			return false, false, err
		}
		return bw.writeBytes([]byte("true")), true, nil
	case 'f':
		ok, err := p.expectLiteral("false")
		if err != nil || !ok {
			return false, false, err
		}
		return bw.writeBytes([]byte("false")), true, nil
	case 'n':
		ok, err := p.expectLiteral("null")
		if err != nil || !ok {
			return false, false, err
		}
		return bw.writeBytes([]byte("null")), true, nil
	default:
		var num []byte
		ok, err := p.scanNumber(&num, bw.limit)
		if err != nil || !ok {
			return false, false, err
		}
		if len(num) == 0 {
			return false, true, nil
		}
		return bw.writeBytes(num), true, nil
	}
}

func (p *streamJSONParser) skipValue(depth int) (bool, error) {
	if depth > maxStreamNestingDepth {
		return false, nil
	}
	b, done, err := p.peek()
	if err != nil || done {
		return false, err
	}
	switch b {
	case '"':
		_, _, _, ok, err := p.readJSONStringTracked(0)
		return ok, err
	case '{':
		_, _, _ = p.next()
		expectComma := false
		for {
			if err := p.skipWS(); err != nil {
				return false, err
			}
			nb, done, err := p.peek()
			if err != nil || done {
				return false, err
			}
			if nb == '}' {
				_, _, _ = p.next()
				return true, nil
			}
			if expectComma {
				if nb != ',' {
					return false, nil
				}
				_, _, _ = p.next()
				if err := p.skipWS(); err != nil {
					return false, err
				}
				ab, done, err := p.peek()
				if err != nil || done || ab == '}' {
					return false, err
				}
			}
			if _, _, _, ok, err := p.readJSONStringTracked(0); err != nil || !ok {
				return false, err
			}
			if err := p.skipWS(); err != nil {
				return false, err
			}
			colon, done, err := p.next()
			if err != nil || done || colon != ':' {
				return false, err
			}
			if err := p.skipWS(); err != nil {
				return false, err
			}
			if ok, err := p.skipValue(depth + 1); err != nil || !ok {
				return false, err
			}
			expectComma = true
		}
	case '[':
		_, _, _ = p.next()
		expectComma := false
		for {
			if err := p.skipWS(); err != nil {
				return false, err
			}
			nb, done, err := p.peek()
			if err != nil || done {
				return false, err
			}
			if nb == ']' {
				_, _, _ = p.next()
				return true, nil
			}
			if expectComma {
				if nb != ',' {
					return false, nil
				}
				_, _, _ = p.next()
				if err := p.skipWS(); err != nil {
					return false, err
				}
				ab, done, err := p.peek()
				if err != nil || done || ab == ']' {
					return false, err
				}
			}
			if ok, err := p.skipValue(depth + 1); err != nil || !ok {
				return false, err
			}
			expectComma = true
		}
	case 't':
		return p.expectLiteral("true")
	case 'f':
		return p.expectLiteral("false")
	case 'n':
		return p.expectLiteral("null")
	default:
		return p.scanNumber(nil, 0)
	}
}

func (p *streamJSONParser) expectLiteral(lit string) (bool, error) {
	for i := 0; i < len(lit); i++ {
		b, done, err := p.next()
		if err != nil || done || b != lit[i] {
			return false, err
		}
	}
	return true, nil
}

func (p *streamJSONParser) scanNumber(dst *[]byte, maxCap int) (bool, error) {
	rec := func(c byte) {
		if dst != nil && len(*dst) < maxCap {
			*dst = append(*dst, c)
		} else if dst != nil {
			*dst = (*dst)[:0]
			maxCap = 0
		}
	}
	b, done, err := p.peek()
	if err != nil || done {
		return false, err
	}
	if b == '-' {
		_, _, _ = p.next()
		rec('-')
		b, done, err = p.peek()
		if err != nil || done {
			return false, err
		}
	}
	switch {
	case b == '0':
		_, _, _ = p.next()
		rec('0')
	case b >= '1' && b <= '9':
		_, _, _ = p.next()
		rec(b)
		for {
			nb, done, err := p.peek()
			if err != nil {
				return false, err
			}
			if done || nb < '0' || nb > '9' {
				break
			}
			_, _, _ = p.next()
			rec(nb)
		}
	default:
		return false, nil
	}
	nb, done, err := p.peek()
	if err != nil {
		return false, err
	}
	if !done && nb == '.' {
		_, _, _ = p.next()
		rec('.')
		d, done, err := p.peek()
		if err != nil || done || d < '0' || d > '9' {
			return false, err
		}
		for {
			d, done, err := p.peek()
			if err != nil {
				return false, err
			}
			if done || d < '0' || d > '9' {
				break
			}
			_, _, _ = p.next()
			rec(d)
		}
	}
	nb, done, err = p.peek()
	if err != nil {
		return false, err
	}
	if !done && (nb == 'e' || nb == 'E') {
		_, _, _ = p.next()
		rec(nb)
		s, done, err := p.peek()
		if err != nil || done {
			return false, err
		}
		if s == '+' || s == '-' {
			_, _, _ = p.next()
			rec(s)
		}
		d, done, err := p.peek()
		if err != nil || done || d < '0' || d > '9' {
			return false, err
		}
		for {
			d, done, err := p.peek()
			if err != nil {
				return false, err
			}
			if done || d < '0' || d > '9' {
				break
			}
			_, _, _ = p.next()
			rec(d)
		}
	}
	return true, nil
}

// ScanNewlineAfter scans a confined AGY transcript starting at scanFrom in
// bounded chunks (default 64 KiB) with NO 16 MiB cap (matching AGY's
// TailScanCap() == 0), safely handling >16 MiB newline-less appends without
// unbounded memory or failing at 16 MiB.
//
// Returns:
//   - `(newlineEnd, true, newlineEnd, nil)` once a `'\n'` is found (offset just past `'\n'`);
//   - `(0, false, scannedTo, nil)` when EOF or deadline is reached before finding `'\n'`.
func ScanNewlineAfter(
	ctx context.Context,
	root *security.ConfinedRoot,
	relPath string,
	id security.FileIdentity,
	scanFrom int64,
	chunkBytes int,
) (newlineEnd int64, found bool, scannedTo int64, err error) {
	if root == nil || scanFrom < 0 {
		return 0, false, 0, ErrInvalidSessionMetadata
	}
	if chunkBytes <= 0 {
		chunkBytes = defaultStreamBufBytes
	}
	if ctx == nil {
		ctx = context.Background()
	}
	offset := min(scanFrom, id.Size)
	if offset >= id.Size || ctx.Err() != nil {
		return 0, false, offset, nil
	}

	rr, err := root.OpenRangeReader(ctx, relPath, id)
	if err != nil {
		if errors.Is(err, security.ErrDeadline) {
			return 0, false, offset, nil
		}
		return 0, false, offset, err
	}
	defer rr.Close()

	for offset < id.Size {
		if ctx.Err() != nil {
			return 0, false, offset, nil
		}
		chunk, eof, rErr := rr.ReadRange(ctx, offset, chunkBytes)
		if rErr != nil {
			if errors.Is(rErr, security.ErrDeadline) {
				return 0, false, offset, nil
			}
			return 0, false, offset, rErr
		}
		if nl := bytes.IndexByte(chunk, '\n'); nl >= 0 {
			end := offset + int64(nl) + 1
			if err := rr.Revalidate(ctx); err != nil {
				return 0, false, offset, err
			}
			return end, true, end, nil
		}
		offset += int64(len(chunk))
		if eof || len(chunk) == 0 {
			break
		}
	}
	if err := rr.Revalidate(ctx); err != nil {
		return 0, false, offset, err
	}
	return 0, false, offset, nil
}
