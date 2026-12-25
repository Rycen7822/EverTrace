package security

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	DetectorRevision        uint32 = 2
	RedactionRevision       uint32 = 2
	RedactionToken                 = "[REDACTED]"
	MaxMetadataTitleChars          = 120
	MaxMetadataTitleBytes          = 256
	MaxEvidenceSurfaceBytes        = 16384

	minSecretValueBytes = 8
	maxJSONScanDepth    = 1024
)

var (
	redactionTokenBytes = []byte(RedactionToken)
	ellipsisUTF8Bytes   = []byte("…")
	asciiEllipsisBytes  = []byte("...")

	ErrRedactionIntegrity = errors.New("security: redaction post-condition check failed")
)

// ArchiveMode reports whether Protect produced an exact or redacted payload.
type ArchiveMode string

const (
	ArchiveExact    ArchiveMode = "exact"
	ArchiveRedacted ArchiveMode = "redacted"
)

// SecretKind identifies the 5 closed secret detector categories.
type SecretKind string

const (
	SecretApiKey              SecretKind = "api_key"
	SecretToken               SecretKind = "token"
	SecretCredential          SecretKind = "credential"
	SecretAuthorizationBearer SecretKind = "authorization_bearer"
	SecretPemPrivateKey       SecretKind = "pem_private_key"
)

func (k SecretKind) priority() uint8 {
	switch k {
	case SecretPemPrivateKey:
		return 3
	case SecretAuthorizationBearer:
		return 2
	case SecretApiKey, SecretToken, SecretCredential:
		return 1
	default:
		return 0
	}
}

type assignmentSpec struct {
	name []byte
	kind SecretKind
}

// Exact closed set of 7 assignment keys (ASCII case-insensitive).
var assignmentSpecs = []assignmentSpec{
	{name: []byte("api_key"), kind: SecretApiKey},
	{name: []byte("apikey"), kind: SecretApiKey},
	{name: []byte("access_token"), kind: SecretToken},
	{name: []byte("token"), kind: SecretToken},
	{name: []byte("password"), kind: SecretCredential},
	{name: []byte("credential"), kind: SecretCredential},
	{name: []byte("secret_key"), kind: SecretCredential},
}

// RedactionSpan records one redacted byte range [Start, End) in the raw input.
type RedactionSpan struct {
	Start     int        `json:"start"`
	End       int        `json:"end"`
	Kind      SecretKind `json:"kind"`
	JSONValue bool       `json:"-"`
}

// ProtectResult holds the redacted bytes and metadata produced by Protect.
type ProtectResult struct {
	Protected         []byte
	RawLength         int64
	Spans             []RedactionSpan
	ArchiveMode       ArchiveMode
	DetectorRevision  uint32
	RedactionRevision uint32
	KeyGeneration     uint64
	SecretDigest      []byte
}

// String formats only metadata and never leaks payload bytes.
func (r ProtectResult) String() string {
	return fmt.Sprintf(
		"ProtectResult{mode:%s, raw_length:%d, spans:%d, detector_rev:%d, redaction_rev:%d, key_gen:%d, has_digest:%t}",
		r.ArchiveMode,
		r.RawLength,
		len(r.Spans),
		r.DetectorRevision,
		r.RedactionRevision,
		r.KeyGeneration,
		len(r.SecretDigest) > 0,
	)
}

// GoString formats only metadata and never leaks payload bytes.
func (r ProtectResult) GoString() string {
	return r.String()
}

// SupportsRevisions reports whether detector and redaction revisions match v2.
func SupportsRevisions(detector, redaction uint32) bool {
	return detector == DetectorRevision && redaction == RedactionRevision
}

// Protect scans raw bytes (including arbitrary non-UTF-8 byte slices) using the
// zero-regex deterministic secret detector, replaces matched spans with [REDACTED]
// (or "[REDACTED]" for JSON secret-key values), and computes the device-keyed
// evertrace.protected_secret v2 HMAC-SHA256 digest when key != nil and secrets were found.
func Protect(raw []byte, key *DeviceKey) ProtectResult {
	candidates := resolveOverlaps(detectCandidates(raw))

	var protected []byte
	if len(candidates) == 0 {
		protected = make([]byte, len(raw))
		copy(protected, raw)
	} else {
		protected = applyRedactions(raw, candidates)
	}

	spans := make([]RedactionSpan, len(candidates))
	for i, c := range candidates {
		spans[i] = RedactionSpan{
			Start:     c.start,
			End:       c.end,
			Kind:      c.kind,
			JSONValue: c.jsonValue,
		}
	}

	mode := ArchiveExact
	if len(spans) > 0 {
		mode = ArchiveRedacted
	}

	var (
		keyGen uint64
		digest []byte
	)
	if key != nil {
		keyGen = key.Generation()
		if len(spans) > 0 {
			encoded := etc1EncodeProtectedSecret(raw, spans)
			mac := key.hmacEncoded(encoded)
			digest = mac[:]
		}
	}

	return ProtectResult{
		Protected:         protected,
		RawLength:         int64(len(raw)),
		Spans:             spans,
		ArchiveMode:       mode,
		DetectorRevision:  DetectorRevision,
		RedactionRevision: RedactionRevision,
		KeyGeneration:     keyGen,
		SecretDigest:      digest,
	}
}

// VerifyRedactionIntegrity enforces the post-condition that every redacted span
// corresponds to at least one [REDACTED] marker in the protected output.
func VerifyRedactionIntegrity(protected []byte, spans []RedactionSpan) error {
	if len(spans) == 0 {
		return nil
	}
	if bytes.Count(protected, redactionTokenBytes) < len(spans) {
		return ErrRedactionIntegrity
	}
	return nil
}

// SanitizeMetadataTitle redacts secrets, collapses whitespace and control chars to a
// single ASCII space, trims, and truncates with '…' (U+2026) enforcing both
// <= 120 Unicode runes and <= 256 UTF-8 bytes without bisecting [REDACTED].
// Returns "" if empty after cleaning.
func SanitizeMetadataTitle(raw string) string {
	norm := normalizeTitleWhitespace(redactTitleText(raw))
	if norm == "" {
		return ""
	}
	// Converge so whitespace/control collapse, overlap unshadowing, or truncation
	// cannot expose a new match on a second pass.
	for range 8 {
		if redacted := redactTitleText(norm); redacted != norm {
			norm = normalizeTitleWhitespace(redacted)
			if norm == "" {
				return ""
			}
			continue
		}
		if utf8.RuneCountInString(norm) <= MaxMetadataTitleChars && len(norm) <= MaxMetadataTitleBytes {
			return norm
		}
		truncated := truncateMetadataTitle(norm)
		if truncated == "" {
			return ""
		}
		if redacted := redactTitleText(truncated); redacted != truncated {
			norm = normalizeTitleWhitespace(redacted)
			if norm == "" {
				return ""
			}
			continue
		}
		return truncated
	}
	if utf8.RuneCountInString(norm) <= MaxMetadataTitleChars && len(norm) <= MaxMetadataTitleBytes {
		return norm
	}
	return truncateMetadataTitle(norm)
}

func redactTitleText(text string) string {
	input := []byte(text)
	candidates := resolveOverlaps(detectCandidates(input))
	if len(candidates) == 0 {
		return text
	}
	return string(applyRedactions(input, candidates))
}

func normalizeTitleWhitespace(text string) string {
	var normalized strings.Builder
	normalized.Grow(len(text))
	pendingSpace := false
	for _, r := range text {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			if normalized.Len() > 0 {
				pendingSpace = true
			}
			continue
		}
		if pendingSpace {
			normalized.WriteByte(' ')
			pendingSpace = false
		}
		normalized.WriteRune(r)
	}
	return normalized.String()
}

func truncateMetadataTitle(norm string) string {
	const ellipsis = '…'
	maxBytes := MaxMetadataTitleBytes - utf8.RuneLen(ellipsis)
	maxChars := MaxMetadataTitleChars - 1

	cut := 0
	runeCount := 0
	for i, r := range norm {
		rLen := utf8.RuneLen(r)
		if runeCount >= maxChars || i+rLen > maxBytes {
			break
		}
		cut = i + rLen
		runeCount++
	}
	cut = avoidSplitRedaction(norm, cut)
	trimmed := strings.TrimRightFunc(norm[:cut], unicode.IsSpace)
	if trimmed == "" {
		return ""
	}
	return trimmed + string(ellipsis)
}

// PresentationKind classifies a protected payload presentation.
type PresentationKind uint8

const (
	PresentationInline PresentationKind = iota
	PresentationPreview
	PresentationUnavailable
)

// PresentationUnavailableReason explains why a payload cannot be presented as text.
type PresentationUnavailableReason string

const (
	PresentationReasonNonText PresentationUnavailableReason = "non_text"
)

// ProtectedPresentation is the safe display projection of a protected payload.
type ProtectedPresentation struct {
	Kind              PresentationKind
	Text              string
	UnavailableReason PresentationUnavailableReason
}

// BuildProtectedPresentation builds an Inline, Preview, or Unavailable(NonText)
// presentation. Preview truncation backs up to a valid UTF-8 boundary and never
// bisects a [REDACTED] token.
func BuildProtectedPresentation(protected []byte, inlinePayloadBytes, previewBytes int) ProtectedPresentation {
	if !utf8.Valid(protected) {
		return ProtectedPresentation{
			Kind:              PresentationUnavailable,
			UnavailableReason: PresentationReasonNonText,
		}
	}
	text := string(protected)
	for _, r := range text {
		if unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' {
			return ProtectedPresentation{
				Kind:              PresentationUnavailable,
				UnavailableReason: PresentationReasonNonText,
			}
		}
	}
	if len(protected) <= inlinePayloadBytes {
		return ProtectedPresentation{
			Kind: PresentationInline,
			Text: text,
		}
	}
	return ProtectedPresentation{
		Kind: PresentationPreview,
		Text: TruncatePreviewSafe(text, previewBytes),
	}
}

// TruncatePreviewSafe truncates UTF-8 text to at most maxBytes without splitting a
// UTF-8 rune or bisecting any [REDACTED] marker.
func TruncatePreviewSafe(text string, maxBytes int) string {
	if maxBytes <= 0 || len(text) == 0 {
		return ""
	}
	if maxBytes >= len(text) {
		return text
	}
	end := maxBytes
	for end > 0 && end < len(text) && !utf8.RuneStart(text[end]) {
		end--
	}
	end = avoidSplitRedaction(text, end)
	return text[:end]
}

func avoidSplitRedaction(text string, end int) int {
	if end <= 0 {
		return 0
	}
	if end > len(text) {
		end = len(text)
	}
	tokLen := len(RedactionToken)
	searchFrom := 0
	for searchFrom < end {
		rel := strings.Index(text[searchFrom:], RedactionToken)
		if rel < 0 {
			break
		}
		start := searchFrom + rel
		if start >= end {
			break
		}
		if start+tokLen > end {
			return start
		}
		searchFrom = start + tokLen
	}
	return end
}

// ---- Candidate detection engine (zero-regex deterministic byte scanners) ----

type candidate struct {
	start     int
	end       int
	kind      SecretKind
	jsonValue bool
}

func detectCandidates(input []byte) []candidate {
	if cands, ok := detectJSONCandidates(input); ok {
		return cands
	}
	return detectTextCandidates(input)
}

func detectTextCandidates(input []byte) []candidate {
	var out []candidate
	detectPEM(input, &out)
	detectBearer(input, &out)
	for _, spec := range assignmentSpecs {
		detectAssignment(input, spec.name, spec.kind, &out)
	}
	return out
}

func detectJSONCandidates(input []byte) ([]candidate, bool) {
	firstNonWS := -1
	for i, b := range input {
		if !isASCIIWhitespace(b) {
			firstNonWS = i
			break
		}
	}
	if firstNonWS < 0 {
		return nil, false
	}
	switch input[firstNonWS] {
	case '{', '[', '"':
	default:
		return nil, false
	}
	if !isValidStrictJSON(input) {
		return nil, false
	}

	var out []candidate
	cursor := 0
	for cursor < len(input) {
		if input[cursor] != '"' {
			cursor++
			continue
		}
		end, ok := jsonStringEnd(input, cursor)
		if !ok {
			return nil, false
		}
		rawInner := input[cursor+1 : end-1]
		var decoded string
		if bytes.IndexByte(rawInner, '\\') >= 0 {
			var decOK bool
			decoded, decOK = decodeJSONString(input[cursor:end])
			if !decOK {
				return nil, false
			}
		} else {
			if !utf8.Valid(rawInner) {
				return nil, false
			}
			decoded = string(rawInner)
		}

		following := end
		for following < len(input) && isASCIIWhitespace(input[following]) {
			following++
		}
		if following < len(input) && input[following] == ':' {
			if kind, isSecret := jsonSecretKind(decoded); isSecret {
				valStart := following + 1
				for valStart < len(input) && isASCIIWhitespace(input[valStart]) {
					valStart++
				}
				valEnd, valOK := scanJSONValue(input, valStart, 0)
				if !valOK {
					return nil, false
				}
				if jsonSecretValue(kind, input[valStart:valEnd]) {
					out = append(out, candidate{
						start:     valStart,
						end:       valEnd,
						kind:      kind,
						jsonValue: true,
					})
					cursor = valEnd
					continue
				}
			}
		}

		innerCands := resolveOverlaps(detectTextCandidates([]byte(decoded)))
		if !mapJSONOffsets(rawInner, innerCands, cursor+1) {
			return nil, false
		}
		out = append(out, innerCands...)
		cursor = end
	}
	return out, true
}

func jsonSecretKind(name string) (SecretKind, bool) {
	if equalFoldASCIIString(name, "authorization") {
		return SecretAuthorizationBearer, true
	}
	for _, spec := range assignmentSpecs {
		if equalFoldASCIIBytesString(spec.name, name) {
			return spec.kind, true
		}
	}
	return "", false
}

func jsonSecretValue(kind SecretKind, rawValue []byte) bool {
	if len(rawValue) == 0 {
		return false
	}
	var decoded string
	if rawValue[0] == '"' {
		var ok bool
		decoded, ok = decodeJSONString(rawValue)
		if !ok {
			return false
		}
	} else {
		if !utf8.Valid(rawValue) {
			return false
		}
		decoded = string(rawValue)
	}
	if kind != SecretAuthorizationBearer {
		return shouldRedactValue([]byte(decoded))
	}
	header := trimASCIIStart(decoded)
	if len(header) < 7 {
		return false
	}
	if !equalFoldASCIIString(header[:6], "bearer") || !isASCIIWhitespace(header[6]) {
		return false
	}
	return shouldRedactValue([]byte(trimASCII(header[6:])))
}

// isRedactedPlaceholder reports whether v consists solely of one or more
// [REDACTED] tokens, optionally followed by a truncation ellipsis ("…" or "...").
// Any real secret prefixed or suffixed with [REDACTED] returns false.
func isRedactedPlaceholder(v []byte) bool {
	if !bytes.HasPrefix(v, redactionTokenBytes) {
		return false
	}
	rest := v
	for bytes.HasPrefix(rest, redactionTokenBytes) {
		rest = rest[len(redactionTokenBytes):]
	}
	return len(rest) == 0 ||
		bytes.Equal(rest, ellipsisUTF8Bytes) ||
		bytes.Equal(rest, asciiEllipsisBytes)
}

// shouldRedactValue reports whether a candidate secret value meets the minimum
// length requirement and is not an already-redacted [REDACTED] placeholder.
func shouldRedactValue(v []byte) bool {
	if isRedactedPlaceholder(v) {
		return false
	}
	// A single trailing U+2026 truncation ellipsis must not push a short (<8B)
	// non-secret value over minSecretValueBytes on re-sanitization.
	eff := v
	if bytes.HasSuffix(eff, ellipsisUTF8Bytes) {
		eff = eff[:len(eff)-len(ellipsisUTF8Bytes)]
	}
	return len(eff) >= minSecretValueBytes
}

func jsonStringEnd(input []byte, start int) (int, bool) {
	cursor := start + 1
	for cursor < len(input) {
		switch input[cursor] {
		case '"':
			return cursor + 1, true
		case '\\':
			cursor += 2
		default:
			cursor++
		}
	}
	return 0, false
}

func mapJSONOffsets(raw []byte, candidates []candidate, offset int) bool {
	cursor := 0
	decoded := 0
	for i := range candidates {
		bounds := [2]*int{&candidates[i].start, &candidates[i].end}
		for _, boundary := range bounds {
			for decoded < *boundary {
				if cursor >= len(raw) {
					return false
				}
				var rawWidth, decWidth int
				b := raw[cursor]
				if b == '\\' {
					if cursor+1 >= len(raw) {
						return false
					}
					if raw[cursor+1] == 'u' {
						if cursor+6 > len(raw) {
							return false
						}
						unit, ok := parseHex4(raw[cursor+2 : cursor+6])
						if !ok {
							return false
						}
						if unit >= 0xD800 && unit <= 0xDBFF {
							if cursor+12 > len(raw) || raw[cursor+6] != '\\' || raw[cursor+7] != 'u' {
								return false
							}
							low, ok := parseHex4(raw[cursor+8 : cursor+12])
							if !ok || low < 0xDC00 || low > 0xDFFF {
								return false
							}
							rawWidth, decWidth = 12, 4
						} else if unit >= 0xDC00 && unit <= 0xDFFF {
							return false
						} else {
							rLen := utf8.RuneLen(rune(unit))
							if rLen < 0 {
								return false
							}
							rawWidth, decWidth = 6, rLen
						}
					} else {
						rawWidth, decWidth = 2, 1
					}
				} else {
					r, w := utf8.DecodeRune(raw[cursor:])
					if r == utf8.RuneError && w == 1 {
						return false
					}
					rawWidth, decWidth = w, w
				}
				cursor += rawWidth
				decoded += decWidth
			}
			if decoded != *boundary || cursor > len(raw) {
				return false
			}
			*boundary = offset + cursor
		}
	}
	return true
}

func detectAssignment(input []byte, name []byte, kind SecretKind, out *[]candidate) {
	cursor := 0
	for {
		rel := findASCIICaseInsensitive(input[cursor:], name)
		if rel < 0 {
			break
		}
		start := cursor + rel
		cursor = start + len(name)
		if (start > 0 && isNameByte(input[start-1])) || (cursor < len(input) && isNameByte(input[cursor])) {
			continue
		}
		val := cursor
		if val < len(input) && (input[val] == '\'' || input[val] == '"') && start > 0 && input[start-1] == input[val] {
			val++
		}
		for val < len(input) && (input[val] == ' ' || input[val] == '\t') {
			val++
		}
		if val >= len(input) || (input[val] != '=' && input[val] != ':') {
			continue
		}
		val++
		for val < len(input) && (input[val] == ' ' || input[val] == '\t') {
			val++
		}
		var quote byte
		if val < len(input) && (input[val] == '\'' || input[val] == '"') {
			quote = input[val]
			val++
		}
		end := val
		for end < len(input) {
			b := input[end]
			if quote != 0 {
				if b == quote || b == '\r' || b == '\n' {
					break
				}
				if quote == '"' && b == '\\' && end+1 < len(input) {
					end += 2
					continue
				}
			} else {
				if b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == ',' || b == ';' {
					break
				}
			}
			end++
		}
		if shouldRedactValue(input[val:end]) {
			*out = append(*out, candidate{
				start: val,
				end:   end,
				kind:  kind,
			})
		}
	}
}

func detectBearer(input []byte, out *[]candidate) {
	prefix := []byte("authorization")
	bearer := []byte("bearer")
	cursor := 0
	for {
		rel := findASCIICaseInsensitive(input[cursor:], prefix)
		if rel < 0 {
			break
		}
		start := cursor + rel
		cursor = start + len(prefix)
		if start > 0 && isNameByte(input[start-1]) {
			continue
		}
		pos := cursor
		if pos < len(input) && (input[pos] == '\'' || input[pos] == '"') && start > 0 && input[start-1] == input[pos] {
			pos++
		}
		for pos < len(input) && (input[pos] == ' ' || input[pos] == '\t') {
			pos++
		}
		if pos >= len(input) || input[pos] != ':' {
			continue
		}
		pos++
		for pos < len(input) && (input[pos] == ' ' || input[pos] == '\t') {
			pos++
		}
		var quote byte
		if pos < len(input) && (input[pos] == '\'' || input[pos] == '"') {
			quote = input[pos]
			pos++
		}
		if pos+len(bearer) > len(input) || !equalFoldASCIIBytes(input[pos:pos+len(bearer)], bearer) {
			continue
		}
		pos += len(bearer)
		if pos >= len(input) || !isASCIIWhitespace(input[pos]) {
			continue
		}
		for pos < len(input) && (input[pos] == ' ' || input[pos] == '\t') {
			pos++
		}
		end := pos
		for end < len(input) && !isASCIIWhitespace(input[end]) && (quote == 0 || input[end] != quote) {
			end++
		}
		if shouldRedactValue(input[pos:end]) {
			*out = append(*out, candidate{
				start: pos,
				end:   end,
				kind:  SecretAuthorizationBearer,
			})
		}
	}
}

func detectPEM(input []byte, out *[]candidate) {
	begin := []byte("-----BEGIN ")
	privateKey := []byte("PRIVATE KEY-----")
	endPrefix := []byte("-----END ")
	dashes := []byte("-----")
	cursor := 0
	for {
		rel := bytes.Index(input[cursor:], begin)
		if rel < 0 {
			break
		}
		start := cursor + rel
		cursor = start + len(begin)
		kindEndRel := bytes.Index(input[cursor:], privateKey)
		if kindEndRel < 0 {
			break
		}
		labelEnd := cursor + kindEndRel + len(privateKey)
		label := input[cursor : labelEnd-5]
		endMarker := make([]byte, 0, len(endPrefix)+len(label)+len(dashes))
		endMarker = append(endMarker, endPrefix...)
		endMarker = append(endMarker, label...)
		endMarker = append(endMarker, dashes...)
		if endRel := bytes.Index(input[labelEnd:], endMarker); endRel >= 0 {
			end := labelEnd + endRel + len(endMarker)
			*out = append(*out, candidate{
				start: start,
				end:   end,
				kind:  SecretPemPrivateKey,
			})
			cursor = end
		}
	}
}

func resolveOverlaps(candidates []candidate) []candidate {
	if len(candidates) <= 1 {
		return candidates
	}
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		if a.kind.priority() != b.kind.priority() {
			return a.kind.priority() > b.kind.priority()
		}
		la, lb := a.end-a.start, b.end-b.start
		if la != lb {
			return la > lb
		}
		return a.start < b.start
	})
	selected := make([]candidate, 0, len(candidates))
	for _, cand := range candidates {
		overlaps := false
		for _, cur := range selected {
			if !(cand.end <= cur.start || cand.start >= cur.end) {
				overlaps = true
				break
			}
		}
		if !overlaps {
			selected = append(selected, cand)
		}
	}
	sort.Slice(selected, func(i, j int) bool {
		return selected[i].start < selected[j].start
	})
	return selected
}

func applyRedactions(input []byte, candidates []candidate) []byte {
	out := make([]byte, 0, len(input))
	cursor := 0
	for _, cand := range candidates {
		out = append(out, input[cursor:cand.start]...)
		if cand.jsonValue {
			out = append(out, '"')
		}
		out = append(out, redactionTokenBytes...)
		if cand.jsonValue {
			out = append(out, '"')
		}
		cursor = cand.end
	}
	out = append(out, input[cursor:]...)
	return out
}

// ---- Strict RFC 8259 JSON value scanner & string decoder (zero-DOM) ----

func isValidStrictJSON(input []byte) bool {
	if !utf8.Valid(input) {
		return false
	}
	pos := skipJSONWS(input, 0)
	end, ok := scanJSONValue(input, pos, 0)
	if !ok {
		return false
	}
	end = skipJSONWS(input, end)
	return end == len(input)
}

func skipJSONWS(input []byte, pos int) int {
	for pos < len(input) {
		switch input[pos] {
		case ' ', '\t', '\n', '\r':
			pos++
		default:
			return pos
		}
	}
	return pos
}

func scanJSONValue(input []byte, pos int, depth int) (int, bool) {
	if depth > maxJSONScanDepth || pos >= len(input) {
		return 0, false
	}
	switch input[pos] {
	case '{':
		return scanJSONObject(input, pos, depth+1)
	case '[':
		return scanJSONArray(input, pos, depth+1)
	case '"':
		return scanJSONString(input, pos)
	case 't':
		if bytes.HasPrefix(input[pos:], []byte("true")) {
			return pos + 4, true
		}
		return 0, false
	case 'f':
		if bytes.HasPrefix(input[pos:], []byte("false")) {
			return pos + 5, true
		}
		return 0, false
	case 'n':
		if bytes.HasPrefix(input[pos:], []byte("null")) {
			return pos + 4, true
		}
		return 0, false
	default:
		if input[pos] == '-' || (input[pos] >= '0' && input[pos] <= '9') {
			return scanJSONNumber(input, pos)
		}
		return 0, false
	}
}

func scanJSONObject(input []byte, pos int, depth int) (int, bool) {
	pos = skipJSONWS(input, pos+1)
	if pos < len(input) && input[pos] == '}' {
		return pos + 1, true
	}
	for {
		if pos >= len(input) || input[pos] != '"' {
			return 0, false
		}
		var ok bool
		pos, ok = scanJSONString(input, pos)
		if !ok {
			return 0, false
		}
		pos = skipJSONWS(input, pos)
		if pos >= len(input) || input[pos] != ':' {
			return 0, false
		}
		pos = skipJSONWS(input, pos+1)
		pos, ok = scanJSONValue(input, pos, depth)
		if !ok {
			return 0, false
		}
		pos = skipJSONWS(input, pos)
		if pos >= len(input) {
			return 0, false
		}
		if input[pos] == '}' {
			return pos + 1, true
		}
		if input[pos] != ',' {
			return 0, false
		}
		pos = skipJSONWS(input, pos+1)
	}
}

func scanJSONArray(input []byte, pos int, depth int) (int, bool) {
	pos = skipJSONWS(input, pos+1)
	if pos < len(input) && input[pos] == ']' {
		return pos + 1, true
	}
	for {
		var ok bool
		pos, ok = scanJSONValue(input, pos, depth)
		if !ok {
			return 0, false
		}
		pos = skipJSONWS(input, pos)
		if pos >= len(input) {
			return 0, false
		}
		if input[pos] == ']' {
			return pos + 1, true
		}
		if input[pos] != ',' {
			return 0, false
		}
		pos = skipJSONWS(input, pos+1)
	}
}

func scanJSONString(input []byte, pos int) (int, bool) {
	if pos >= len(input) || input[pos] != '"' {
		return 0, false
	}
	pos++
	for pos < len(input) {
		b := input[pos]
		if b == '"' {
			return pos + 1, true
		}
		if b < 0x20 {
			return 0, false
		}
		if b == '\\' {
			pos++
			if pos >= len(input) {
				return 0, false
			}
			switch input[pos] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				pos++
			case 'u':
				if pos+5 > len(input) {
					return 0, false
				}
				unit, ok := parseHex4(input[pos+1 : pos+5])
				if !ok {
					return 0, false
				}
				pos += 5
				if unit >= 0xD800 && unit <= 0xDBFF {
					if pos+6 > len(input) || input[pos] != '\\' || input[pos+1] != 'u' {
						return 0, false
					}
					low, ok := parseHex4(input[pos+2 : pos+6])
					if !ok || low < 0xDC00 || low > 0xDFFF {
						return 0, false
					}
					pos += 6
				} else if unit >= 0xDC00 && unit <= 0xDFFF {
					return 0, false
				}
			default:
				return 0, false
			}
			continue
		}
		if b < 0x80 {
			pos++
		} else {
			r, w := utf8.DecodeRune(input[pos:])
			if r == utf8.RuneError && w == 1 {
				return 0, false
			}
			pos += w
		}
	}
	return 0, false
}

func scanJSONNumber(input []byte, pos int) (int, bool) {
	if pos < len(input) && input[pos] == '-' {
		pos++
	}
	if pos >= len(input) {
		return 0, false
	}
	if input[pos] == '0' {
		pos++
	} else if input[pos] >= '1' && input[pos] <= '9' {
		pos++
		for pos < len(input) && input[pos] >= '0' && input[pos] <= '9' {
			pos++
		}
	} else {
		return 0, false
	}
	if pos < len(input) && input[pos] == '.' {
		pos++
		if pos >= len(input) || input[pos] < '0' || input[pos] > '9' {
			return 0, false
		}
		for pos < len(input) && input[pos] >= '0' && input[pos] <= '9' {
			pos++
		}
	}
	if pos < len(input) && (input[pos] == 'e' || input[pos] == 'E') {
		pos++
		if pos < len(input) && (input[pos] == '+' || input[pos] == '-') {
			pos++
		}
		if pos >= len(input) || input[pos] < '0' || input[pos] > '9' {
			return 0, false
		}
		for pos < len(input) && input[pos] >= '0' && input[pos] <= '9' {
			pos++
		}
	}
	return pos, true
}

func decodeJSONString(rawWithQuotes []byte) (string, bool) {
	if len(rawWithQuotes) < 2 || rawWithQuotes[0] != '"' || rawWithQuotes[len(rawWithQuotes)-1] != '"' {
		return "", false
	}
	inner := rawWithQuotes[1 : len(rawWithQuotes)-1]
	var out strings.Builder
	out.Grow(len(inner))
	for i := 0; i < len(inner); {
		b := inner[i]
		if b < 0x20 || b == '"' {
			return "", false
		}
		if b == '\\' {
			i++
			if i >= len(inner) {
				return "", false
			}
			switch inner[i] {
			case '"':
				out.WriteByte('"')
				i++
			case '\\':
				out.WriteByte('\\')
				i++
			case '/':
				out.WriteByte('/')
				i++
			case 'b':
				out.WriteByte('\b')
				i++
			case 'f':
				out.WriteByte('\f')
				i++
			case 'n':
				out.WriteByte('\n')
				i++
			case 'r':
				out.WriteByte('\r')
				i++
			case 't':
				out.WriteByte('\t')
				i++
			case 'u':
				if i+5 > len(inner) {
					return "", false
				}
				unit, ok := parseHex4(inner[i+1 : i+5])
				if !ok {
					return "", false
				}
				i += 5
				if unit >= 0xD800 && unit <= 0xDBFF {
					if i+6 > len(inner) || inner[i] != '\\' || inner[i+1] != 'u' {
						return "", false
					}
					low, ok := parseHex4(inner[i+2 : i+6])
					if !ok || low < 0xDC00 || low > 0xDFFF {
						return "", false
					}
					i += 6
					out.WriteRune(utf16.DecodeRune(rune(unit), rune(low)))
				} else if unit >= 0xDC00 && unit <= 0xDFFF {
					return "", false
				} else {
					out.WriteRune(rune(unit))
				}
			default:
				return "", false
			}
			continue
		}
		if b < 0x80 {
			out.WriteByte(b)
			i++
		} else {
			r, w := utf8.DecodeRune(inner[i:])
			if r == utf8.RuneError && w == 1 {
				return "", false
			}
			out.WriteRune(r)
			i += w
		}
	}
	return out.String(), true
}

func parseHex4(b []byte) (uint16, bool) {
	if len(b) != 4 {
		return 0, false
	}
	v, err := strconv.ParseUint(string(b), 16, 16)
	if err != nil {
		return 0, false
	}
	return uint16(v), true
}

// ---- ASCII byte helpers ----

func isASCIIWhitespace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\x0c' || b == '\r'
}

func isNameByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func asciiLower(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

func equalFoldASCIIBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if asciiLower(a[i]) != asciiLower(b[i]) {
			return false
		}
	}
	return true
}

func equalFoldASCIIString(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if asciiLower(a[i]) != asciiLower(b[i]) {
			return false
		}
	}
	return true
}

func equalFoldASCIIBytesString(a []byte, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if asciiLower(a[i]) != asciiLower(b[i]) {
			return false
		}
	}
	return true
}

func findASCIICaseInsensitive(haystack, needle []byte) int {
	n := len(needle)
	if n == 0 {
		return 0
	}
	if n > len(haystack) {
		return -1
	}
	firstLo := asciiLower(needle[0])
	firstHi := firstLo
	if firstLo >= 'a' && firstLo <= 'z' {
		firstHi = firstLo - ('a' - 'A')
	}
	limit := len(haystack) - n
	for i := 0; i <= limit; i++ {
		if haystack[i] != firstLo && haystack[i] != firstHi {
			continue
		}
		if equalFoldASCIIBytes(haystack[i:i+n], needle) {
			return i
		}
	}
	return -1
}

func trimASCIIStart(s string) string {
	i := 0
	for i < len(s) && isASCIIWhitespace(s[i]) {
		i++
	}
	return s[i:]
}

func trimASCII(s string) string {
	s = trimASCIIStart(s)
	j := len(s)
	for j > 0 && isASCIIWhitespace(s[j-1]) {
		j--
	}
	return s[:j]
}
