package agy

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/adapter"
	"evertrace/internal/hostwire/jsonscan"
)

const (
	maxFrontmatterBytes = 64 * 1024
	maxFrontmatterLines = 512
	maxYAMLNestingDepth = 8
	maxYAMLFlowDepth    = 16
)

var (
	// ErrInventoryInvalid indicates an asset is missing required frontmatter
	// structure or required fields (`---`, non-empty `description`, `name <= 64` runes).
	ErrInventoryInvalid = fmt.Errorf("%w: agy invalid skill frontmatter", adapter.ErrInventoryInvalid)
	// ErrInventoryUnsupported indicates frontmatter uses unsupported or
	// malformed YAML syntax (ADR-0001 #4 fail-closed boundary).
	ErrInventoryUnsupported = fmt.Errorf("%w: agy unsupported or malformed YAML frontmatter", adapter.ErrInventoryUnsupported)
)

// ParseSkillFrontmatter parses AGY `SKILL.md` YAML 1.2 frontmatter using a
// zero-dependency, bounded, fail-closed parser matching ADR-0001 #4 and
// `evertrace-agy/src/inventory/frontmatter.rs`.
//
// Accepts:
//   - UTF-8 (with optional BOM), opening `---` at col 0, closing `---` or `...` at col 0
//   - plain scalars (multiline folded, `#` comments), double-quoted (JSON escapes),
//     single-quoted (`”` escape), block scalars (`|`, `|-`, `|+`, `>`, `>-`, `>+`,
//     explicit indent `1..=9`), nested block maps & sequences, single-line flow collections
//   - YAML 1.2 bare `inf` / `nan` strings (while rejecting `.inf`/`.nan`/booleans/numbers)
//
// Fails closed (`ErrInventoryUnsupported`) on:
//   - > 64 KiB, > 512 lines, nesting > 8, flow depth > 16, NUL bytes, invalid UTF-8
//   - tab indentation, unclosed delimiters, duplicate keys at any level
//   - anchors/aliases/tags (`& * ! % @ \“), multiline flow, `?` explicit keys in flow
//   - non-string scalars for `name` or `description`
func ParseSkillFrontmatter(raw []byte, fallbackName string) (name, description string, err error) {
	if !utf8.Valid(raw) {
		return "", "", ErrInventoryUnsupported
	}
	text := string(raw)
	text = strings.TrimPrefix(text, "\uFEFF")

	allLines := splitLinesLikeRust(text)
	if len(allLines) == 0 ||
		strings.HasPrefix(allLines[0], " ") ||
		strings.HasPrefix(allLines[0], "\t") ||
		trimEndSpace(allLines[0]) != "---" {
		return "", "", ErrInventoryInvalid
	}

	fmLines := make([]string, 0, 32)
	fmBytes := 0
	closed := false
	for _, line := range allLines[1:] {
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") {
			trimmedEnd := trimEndSpace(line)
			if trimmedEnd == "---" || trimmedEnd == "..." {
				closed = true
				break
			}
		}
		fmBytes += len(line) + 1
		if fmBytes > maxFrontmatterBytes ||
			len(fmLines) >= maxFrontmatterLines ||
			strings.IndexByte(line, 0) >= 0 {
			return "", "", ErrInventoryUnsupported
		}
		fmLines = append(fmLines, line)
	}
	if !closed {
		return "", "", ErrInventoryUnsupported
	}
	if len(fmLines) == 0 {
		return "", "", ErrInventoryInvalid
	}

	seenKeys := make(map[string]struct{}, 8)
	var (
		nameVal string
		hasName bool
		descVal string
		hasDesc bool
	)

	idx := 0
	for idx < len(fmLines) {
		line := fmLines[idx]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			idx++
			continue
		}
		if startsWithUnicodeSpace(line) {
			return "", "", ErrInventoryUnsupported
		}
		key, rest, ok := strings.Cut(line, ":")
		if !ok ||
			!validYAMLKey(key) ||
			(rest != "" && rest[0] != ' ' && rest[0] != '\t') {
			return "", "", ErrInventoryUnsupported
		}
		if _, dup := seenKeys[key]; dup {
			return "", "", ErrInventoryUnsupported
		}
		seenKeys[key] = struct{}{}
		idx++

		if key == "name" || key == "description" {
			val, present, err := parseYAMLScalarValue(strings.TrimSpace(rest), fmLines, &idx, 0, true)
			if err != nil {
				return "", "", err
			}
			if key == "name" {
				nameVal = val
				hasName = present
			} else {
				descVal = val
				hasDesc = present
			}
		} else {
			if err := validateYAMLAuxValue(rest, fmLines, &idx, 0, 0); err != nil {
				return "", "", err
			}
		}
	}

	clean := func(v string) string {
		return strings.Join(strings.Fields(v), " ")
	}
	finalName := ""
	if hasName {
		finalName = clean(nameVal)
	}
	if finalName == "" {
		finalName = fallbackName
	}
	finalDesc := ""
	if hasDesc {
		finalDesc = clean(descVal)
	}
	if finalDesc == "" {
		return "", "", ErrInventoryInvalid
	}
	if finalName == "" || utf8.RuneCountInString(finalName) > 64 {
		return "", "", ErrInventoryInvalid
	}
	return finalName, finalDesc, nil
}

// splitLinesLikeRust matches Rust str::lines(): splits on `\n` or `\r\n`,
// dropping a single trailing newline at EOF.
func splitLinesLikeRust(text string) []string {
	if text == "" {
		return nil
	}
	var lines []string
	for len(text) > 0 {
		nl := strings.IndexByte(text, '\n')
		if nl < 0 {
			lines = append(lines, text)
			break
		}
		line := text[:nl]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		lines = append(lines, line)
		text = text[nl+1:]
	}
	return lines
}

func trimEndSpace(s string) string {
	return strings.TrimRightFunc(s, unicode.IsSpace)
}

func startsWithUnicodeSpace(s string) bool {
	if s == "" {
		return false
	}
	r, _ := utf8.DecodeRuneInString(s)
	return unicode.IsSpace(r)
}

func validYAMLKey(key string) bool {
	if key == "" {
		return false
	}
	first := key[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_') {
		return false
	}
	for i := 0; i < len(key); i++ {
		b := key[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '-') {
			return false
		}
	}
	return true
}

func validYAMLAuxKey(key string) bool {
	if key == "" {
		return false
	}
	first := key[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || (first >= '0' && first <= '9') || first == '_') {
		return false
	}
	for i := 0; i < len(key); i++ {
		b := key[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-') {
			return false
		}
	}
	return true
}

// parseYAMLBlockScalarHeader parses `|`, `|-`, `|+`, `>`, `>-`, `>+`, and
// optional explicit indent `1..=9` in either order (e.g. `|2`, `|-2`, `|2-`).
// Returns (explicitIndent, hasExplicit, isBlockHeader).
func parseYAMLBlockScalarHeader(value string) (int, bool, bool) {
	if value == "" || (value[0] != '|' && value[0] != '>') {
		return 0, false, false
	}
	header := stripYAMLPlainComment(value)
	tail := header[1:]
	switch len(tail) {
	case 0:
		return 0, false, true
	case 1:
		c := tail[0]
		if c == '-' || c == '+' {
			return 0, false, true
		}
		if c >= '1' && c <= '9' {
			return int(c - '0'), true, true
		}
		return 0, false, false
	case 2:
		a, b := tail[0], tail[1]
		if (a == '-' || a == '+') && b >= '1' && b <= '9' {
			return int(b - '0'), true, true
		}
		if a >= '1' && a <= '9' && (b == '-' || b == '+') {
			return int(a - '0'), true, true
		}
		return 0, false, false
	default:
		return 0, false, false
	}
}

func validYAMLTrailingComment(trailing string) bool {
	if trailing == "" {
		return true
	}
	if trailing[0] != ' ' && trailing[0] != '\t' {
		return false
	}
	trimmed := strings.TrimLeft(trailing, " \t")
	return trimmed == "" || strings.HasPrefix(trimmed, "#")
}

func stripYAMLPlainComment(value string) string {
	for i := 0; i < len(value); i++ {
		if value[i] == '#' && (i == 0 || value[i-1] == ' ' || value[i-1] == '\t') {
			return strings.TrimRight(value[:i], " \t")
		}
	}
	return strings.TrimRight(value, " \t")
}

func parseYAMLDoubleQuotedPrefix(raw string) (string, string, error) {
	if raw == "" || raw[0] != '"' {
		return "", "", ErrInventoryUnsupported
	}
	data := []byte(raw)
	pos := 0
	span, ok := jsonscan.ScanJSONString(data, &pos)
	if !ok {
		return "", "", ErrInventoryUnsupported
	}
	out, ok := jsonscan.DecodeString(data, span)
	if !ok {
		return "", "", ErrInventoryUnsupported
	}
	return out, raw[pos:], nil
}

func parseYAMLDoubleQuoted(raw string) (string, error) {
	out, rest, err := parseYAMLDoubleQuotedPrefix(raw)
	if err != nil {
		return "", err
	}
	if !validYAMLTrailingComment(rest) {
		return "", ErrInventoryUnsupported
	}
	return out, nil
}

func parseYAMLSingleQuotedPrefix(raw string) (string, string, error) {
	if raw == "" || raw[0] != '\'' {
		return "", "", ErrInventoryUnsupported
	}
	var out strings.Builder
	i := 1
	for i < len(raw) {
		if raw[i] == '\'' {
			if i+1 < len(raw) && raw[i+1] == '\'' {
				out.WriteByte('\'')
				i += 2
				continue
			}
			return out.String(), raw[i+1:], nil
		}
		out.WriteByte(raw[i])
		i++
	}
	return "", "", ErrInventoryUnsupported
}

func parseYAMLSingleQuoted(raw string) (string, error) {
	out, rest, err := parseYAMLSingleQuotedPrefix(raw)
	if err != nil {
		return "", err
	}
	if !validYAMLTrailingComment(rest) {
		return "", ErrInventoryUnsupported
	}
	return out, nil
}

func parseYAMLBlockScalar(
	lines []string,
	idx *int,
	parentIndent int,
	explicitIndent int,
	hasExplicit bool,
) (string, bool, error) {
	var block []string
	baseIndent := 0
	hasBase := false
	if hasExplicit {
		baseIndent = parentIndent + explicitIndent
		hasBase = true
	}
	for *idx < len(lines) {
		next := lines[*idx]
		if strings.TrimSpace(next) == "" {
			block = append(block, "")
			*idx++
			continue
		}
		indent, err := yamlLineIndent(next)
		if err != nil {
			return "", false, err
		}
		if indent <= parentIndent {
			break
		}
		if !hasBase {
			baseIndent = indent
			hasBase = true
		} else if indent < baseIndent {
			return "", false, ErrInventoryUnsupported
		}
		block = append(block, next[baseIndent:])
		*idx++
	}
	joined := strings.TrimSpace(strings.Join(block, "\n"))
	if joined == "" {
		return "", false, nil
	}
	return joined, true, nil
}

func isYAMLNonStringScalar(value string) bool {
	switch value {
	case "true", "True", "TRUE", "false", "False", "FALSE":
		return true
	}
	unsigned := value
	if len(unsigned) > 0 && (unsigned[0] == '+' || unsigned[0] == '-') {
		unsigned = unsigned[1:]
	}
	switch unsigned {
	case ".inf", ".Inf", ".INF":
		return true
	}
	switch value {
	case ".nan", ".NaN", ".NAN":
		return true
	}
	if oct, ok := strings.CutPrefix(value, "0o"); ok {
		return oct != "" && allOctal(oct)
	}
	if hx, ok := strings.CutPrefix(value, "0x"); ok {
		return hx != "" && allHex(hx)
	}
	if unsigned == "" {
		return false
	}
	if allASCII(unsigned, isASCIIDigit) {
		return true
	}
	mantissa := unsigned
	exp := ""
	hasExp := false
	if pos := strings.IndexAny(unsigned, "eE"); pos >= 0 {
		mantissa = unsigned[:pos]
		exp = unsigned[pos+1:]
		hasExp = true
	}
	if hasExp {
		expDigits := exp
		if len(expDigits) > 0 && (expDigits[0] == '+' || expDigits[0] == '-') {
			expDigits = expDigits[1:]
		}
		if expDigits == "" || !allASCII(expDigits, isASCIIDigit) {
			return false
		}
	}
	if intPart, fracPart, hasDot := strings.Cut(mantissa, "."); hasDot {
		return (intPart != "" || fracPart != "") &&
			allASCII(intPart, isASCIIDigit) &&
			allASCII(fracPart, isASCIIDigit)
	}
	return hasExp && mantissa != "" && allASCII(mantissa, isASCIIDigit)
}

func isASCIIDigit(b byte) bool { return b >= '0' && b <= '9' }

func allASCII(s string, pred func(byte) bool) bool {
	for i := 0; i < len(s); i++ {
		if !pred(s[i]) {
			return false
		}
	}
	return true
}

func allOctal(s string) bool {
	return allASCII(s, func(b byte) bool { return b >= '0' && b <= '7' })
}

func allHex(s string) bool {
	return allASCII(s, func(b byte) bool {
		return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
	})
}

func parseYAMLScalarValue(
	trimmed string,
	lines []string,
	idx *int,
	parentIndent int,
	requireString bool,
) (string, bool, error) {
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		if err := rejectUnexpectedIndentedContinuation(lines, *idx, parentIndent); err != nil {
			return "", false, err
		}
		return "", false, nil
	}
	switch trimmed[0] {
	case '&', '*', '!', '%', '@', '`':
		return "", false, ErrInventoryUnsupported
	case '|', '>':
		expIndent, hasExp, ok := parseYAMLBlockScalarHeader(trimmed)
		if !ok {
			return "", false, ErrInventoryUnsupported
		}
		return parseYAMLBlockScalar(lines, idx, parentIndent, expIndent, hasExp)
	case '[', '{':
		if requireString {
			return "", false, ErrInventoryUnsupported
		}
		if err := validateYAMLSingleLineFlow(trimmed); err != nil {
			return "", false, err
		}
		if err := rejectUnexpectedIndentedContinuation(lines, *idx, parentIndent); err != nil {
			return "", false, err
		}
		return "", false, nil
	case '"':
		parsed, err := parseYAMLDoubleQuoted(trimmed)
		if err != nil {
			return "", false, err
		}
		if err := rejectUnexpectedIndentedContinuation(lines, *idx, parentIndent); err != nil {
			return "", false, err
		}
		return parsed, true, nil
	case '\'':
		parsed, err := parseYAMLSingleQuoted(trimmed)
		if err != nil {
			return "", false, err
		}
		if err := rejectUnexpectedIndentedContinuation(lines, *idx, parentIndent); err != nil {
			return "", false, err
		}
		return parsed, true, nil
	}

	cleaned := stripYAMLPlainComment(trimmed)
	if requireString {
		switch cleaned {
		case "", "null", "Null", "NULL", "~":
			if err := rejectUnexpectedIndentedContinuation(lines, *idx, parentIndent); err != nil {
				return "", false, err
			}
			return "", false, nil
		}
	}
	if strings.Contains(cleaned, ": ") || strings.HasSuffix(cleaned, ":") {
		return "", false, ErrInventoryUnsupported
	}

	parts := []string{cleaned}
	for *idx < len(lines) {
		next := lines[*idx]
		nt := strings.TrimSpace(next)
		if nt == "" || strings.HasPrefix(nt, "#") {
			*idx++
			continue
		}
		indent, err := yamlLineIndent(next)
		if err != nil {
			return "", false, err
		}
		if indent <= parentIndent {
			break
		}
		cont := stripYAMLPlainComment(nt)
		if strings.Contains(cont, ": ") || strings.HasSuffix(cont, ":") {
			return "", false, ErrInventoryUnsupported
		}
		if cont != "" {
			parts = append(parts, cont)
		}
		*idx++
	}
	if requireString && len(parts) == 1 && isYAMLNonStringScalar(parts[0]) {
		return "", false, ErrInventoryUnsupported
	}
	return strings.Join(parts, " "), true, nil
}

func isYAMLFlowSep(hasNext bool, nextByte byte) bool {
	if !hasNext {
		return true
	}
	switch nextByte {
	case ' ', '\t', ',', ']', '}', '#':
		return true
	default:
		return false
	}
}

func validateYAMLSingleLineFlow(raw string) error {
	trailing, err := parseFlowCollection(raw, 0)
	if err != nil {
		return err
	}
	if !validYAMLTrailingComment(trailing) {
		return ErrInventoryUnsupported
	}
	return nil
}

type flowAtomKind uint8

const (
	flowAtomPlain flowAtomKind = iota
	flowAtomQuoted
	flowAtomCollection
)

func parseFlowCollection(raw string, depth int) (string, error) {
	if depth >= maxYAMLFlowDepth || raw == "" {
		return "", ErrInventoryUnsupported
	}
	var (
		closeByte byte
		isMapping bool
		seenKeys  map[string]struct{}
	)
	switch raw[0] {
	case '[':
		closeByte = ']'
	case '{':
		closeByte = '}'
		isMapping = true
		seenKeys = make(map[string]struct{}, 4)
	default:
		return "", ErrInventoryUnsupported
	}
	rest := raw[1:]
	for {
		rest = strings.TrimLeft(rest, " \t")
		if len(rest) > 0 && rest[0] == closeByte {
			return rest[1:], nil
		}
		firstVal, afterFirst, firstKind, err := parseFlowAtom(rest, depth)
		if err != nil {
			return "", err
		}
		if isMapping {
			if firstKind == flowAtomCollection {
				return "", ErrInventoryUnsupported
			}
			if _, dup := seenKeys[firstVal]; dup {
				return "", ErrInventoryUnsupported
			}
			seenKeys[firstVal] = struct{}{}
		}
		rest = strings.TrimLeft(afterFirst, " \t")
		isColon := len(rest) > 0 && rest[0] == ':' &&
			(firstKind != flowAtomPlain || isYAMLFlowSep(len(rest) > 1, byteAtOrZero(rest, 1)))
		if isColon {
			if firstKind == flowAtomCollection {
				return "", ErrInventoryUnsupported
			}
			rest = strings.TrimLeft(rest[1:], " \t")
			if len(rest) == 0 || (rest[0] != ',' && rest[0] != ']' && rest[0] != '}') {
				_, afterVal, _, err := parseFlowAtom(rest, depth)
				if err != nil {
					return "", err
				}
				rest = strings.TrimLeft(afterVal, " \t")
			}
		}
		if len(rest) == 0 {
			return "", ErrInventoryUnsupported
		}
		switch rest[0] {
		case closeByte:
			return rest[1:], nil
		case ',':
			rest = rest[1:]
		default:
			return "", ErrInventoryUnsupported
		}
	}
}

func byteAtOrZero(s string, idx int) byte {
	if idx < len(s) {
		return s[idx]
	}
	return 0
}

func parseFlowAtom(raw string, depth int) (string, string, flowAtomKind, error) {
	if raw == "" {
		return "", "", flowAtomPlain, ErrInventoryUnsupported
	}
	first := raw[0]
	switch first {
	case '[', '{':
		rem, err := parseFlowCollection(raw, depth+1)
		return "", rem, flowAtomCollection, err
	case '"':
		decoded, rem, err := parseYAMLDoubleQuotedPrefix(raw)
		if err != nil {
			return "", "", flowAtomQuoted, err
		}
		return decoded, rem, flowAtomQuoted, nil
	case '\'':
		decoded, rem, err := parseYAMLSingleQuotedPrefix(raw)
		if err != nil {
			return "", "", flowAtomQuoted, err
		}
		return decoded, rem, flowAtomQuoted, nil
	case ',', ']', '}', ':', '&', '*', '!', '%', '@', '`', '|', '>', '#':
		return "", "", flowAtomPlain, ErrInventoryUnsupported
	case '?':
		if isYAMLFlowSep(len(raw) > 1, byteAtOrZero(raw, 1)) {
			return "", "", flowAtomPlain, ErrInventoryUnsupported
		}
	}

	idx := 0
	for idx < len(raw) {
		b := raw[idx]
		if b == ',' || b == ']' || b == '}' || b == '[' || b == '{' ||
			(b == ':' && isYAMLFlowSep(idx+1 < len(raw), byteAtOrZero(raw, idx+1))) ||
			(b == '#' && idx > 0 && (raw[idx-1] == ' ' || raw[idx-1] == '\t')) {
			break
		}
		idx++
	}
	trimmed := strings.TrimRight(raw[:idx], " \t")
	if trimmed == "" {
		return "", "", flowAtomPlain, ErrInventoryUnsupported
	}
	return trimmed, raw[idx:], flowAtomPlain, nil
}

func validateYAMLAuxValue(rest string, lines []string, idx *int, parentIndent, depth int) error {
	if depth > maxYAMLNestingDepth {
		return ErrInventoryUnsupported
	}
	trimmed := strings.TrimSpace(rest)
	if trimmed == "" || strings.HasPrefix(trimmed, "#") {
		return validateYAMLBlock(lines, idx, parentIndent, depth+1, true)
	}
	_, _, err := parseYAMLScalarValue(trimmed, lines, idx, parentIndent, false)
	return err
}

func skipYAMLBlankAndComments(lines []string, idx *int) {
	for *idx < len(lines) {
		t := strings.TrimSpace(lines[*idx])
		if t == "" || strings.HasPrefix(t, "#") {
			*idx++
			continue
		}
		break
	}
}

func yamlLineIndent(line string) (int, error) {
	if strings.HasPrefix(line, "\t") {
		return 0, ErrInventoryUnsupported
	}
	n := 0
	for n < len(line) && line[n] == ' ' {
		n++
	}
	return n, nil
}

func rejectUnexpectedIndentedContinuation(lines []string, pos, parentIndent int) error {
	skipYAMLBlankAndComments(lines, &pos)
	if pos < len(lines) {
		indent, err := yamlLineIndent(lines[pos])
		if err != nil {
			return err
		}
		if indent > parentIndent {
			return ErrInventoryUnsupported
		}
	}
	return nil
}

func isYAMLSequenceLine(trimmed string) bool {
	return trimmed == "-" || strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "-\t")
}

func validateYAMLBlock(
	lines []string,
	idx *int,
	parentIndent, depth int,
	allowSameIndentSeq bool,
) error {
	if depth > maxYAMLNestingDepth {
		return ErrInventoryUnsupported
	}
	skipYAMLBlankAndComments(lines, idx)
	if *idx >= len(lines) {
		return nil
	}
	first := lines[*idx]
	blockIndent, err := yamlLineIndent(first)
	if err != nil {
		return err
	}
	firstTrimmed := first[blockIndent:]
	if blockIndent < parentIndent ||
		(blockIndent == parentIndent && !(allowSameIndentSeq && isYAMLSequenceLine(firstTrimmed))) {
		return nil
	}
	if isYAMLSequenceLine(firstTrimmed) {
		for {
			skipYAMLBlankAndComments(lines, idx)
			if *idx >= len(lines) {
				break
			}
			line := lines[*idx]
			indent, err := yamlLineIndent(line)
			if err != nil {
				return err
			}
			if indent < blockIndent {
				break
			}
			if indent > blockIndent {
				return ErrInventoryUnsupported
			}
			content := line[indent:]
			if !isYAMLSequenceLine(content) {
				if blockIndent == parentIndent && allowSameIndentSeq {
					break
				}
				return ErrInventoryUnsupported
			}
			*idx++
			afterDash := strings.TrimLeft(content[1:], " \t")
			if afterDash == "" || strings.HasPrefix(afterDash, "#") {
				if err := validateYAMLBlock(lines, idx, blockIndent, depth+1, false); err != nil {
					return err
				}
			} else if k, r, ok := strings.Cut(afterDash, ":"); ok &&
				validYAMLAuxKey(k) &&
				(r == "" || r[0] == ' ' || r[0] == '\t') {
				wsAfterDash := len(content[1:]) - len(strings.TrimLeft(content[1:], " \t"))
				itemIndent := blockIndent + 1 + wsAfterDash
				if err := validateYAMLAuxValue(r, lines, idx, itemIndent, depth+1); err != nil {
					return err
				}
				if err := validateYAMLMappingAtIndent(lines, idx, itemIndent, depth+1, k); err != nil {
					return err
				}
			} else {
				if err := validateYAMLAuxValue(afterDash, lines, idx, blockIndent, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return validateYAMLMappingAtIndent(lines, idx, blockIndent, depth, "")
}

func validateYAMLMappingAtIndent(
	lines []string,
	idx *int,
	mapIndent, depth int,
	initialKey string,
) error {
	seenKeys := make(map[string]struct{}, 8)
	if initialKey != "" {
		seenKeys[initialKey] = struct{}{}
	}
	for {
		skipYAMLBlankAndComments(lines, idx)
		if *idx >= len(lines) {
			break
		}
		line := lines[*idx]
		indent, err := yamlLineIndent(line)
		if err != nil {
			return err
		}
		if indent < mapIndent {
			break
		}
		if indent > mapIndent {
			return ErrInventoryUnsupported
		}
		content := line[indent:]
		key, rest, ok := strings.Cut(content, ":")
		if !ok ||
			!validYAMLAuxKey(key) ||
			(rest != "" && rest[0] != ' ' && rest[0] != '\t') {
			return ErrInventoryUnsupported
		}
		if _, dup := seenKeys[key]; dup {
			return ErrInventoryUnsupported
		}
		seenKeys[key] = struct{}{}
		*idx++
		if err := validateYAMLAuxValue(rest, lines, idx, mapIndent, depth+1); err != nil {
			return err
		}
	}
	return nil
}
