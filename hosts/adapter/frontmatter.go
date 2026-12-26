package adapter

import (
	"errors"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/edge/jsonscan"
)

const (
	DefaultMaxFrontmatterBytes = 64 * 1024
	DefaultMaxFrontmatterLines = 512
)

type SkillFrontmatterOptions struct {
	AllowYAML12          bool
	LenientAuxiliaryKeys bool
	StrictDelimiters     bool
	MaxBytes             int
	MaxLines             int
}

func ParseScalarSkillFrontmatter(data []byte, fallbackName string) (name, description string, err error) {
	return ParseSkillFrontmatter(data, fallbackName, SkillFrontmatterOptions{})
}

func ParseSkillFrontmatter(
	data []byte,
	fallbackName string,
	opts SkillFrontmatterOptions,
) (name, description string, err error) {
	syntaxErr := ErrInventoryInvalid
	if opts.StrictDelimiters {
		syntaxErr = ErrInventoryUnsupported
	}
	if !utf8.Valid(data) {
		return "", "", syntaxErr
	}
	text := string(data)
	if opts.AllowYAML12 {
		text = strings.TrimPrefix(text, "\uFEFF")
	}
	if text == "" {
		return "", "", ErrInventoryInvalid
	}
	allLines := strings.Split(text, "\n")
	for i := range allLines {
		allLines[i] = strings.TrimSuffix(allLines[i], "\r")
	}
	if !matchDelimiter(allLines[0], opts.StrictDelimiters, false) {
		return "", "", ErrInventoryInvalid
	}

	maxBytes, maxLines := opts.MaxBytes, opts.MaxLines
	if maxBytes <= 0 {
		maxBytes = DefaultMaxFrontmatterBytes
	}
	if maxLines <= 0 {
		maxLines = DefaultMaxFrontmatterLines
	}

	fmLines := make([]string, 0, 16)
	fmBytes := 0
	closed := false
	for _, line := range allLines[1:] {
		if matchDelimiter(line, opts.StrictDelimiters, opts.AllowYAML12) {
			closed = true
			break
		}
		fmBytes += len(line) + 1
		if fmBytes > maxBytes || len(fmLines) >= maxLines || hasControlChar(line, false) {
			return "", "", ErrInventoryUnsupported
		}
		fmLines = append(fmLines, line)
	}
	if !closed {
		return "", "", syntaxErr
	}
	if len(fmLines) == 0 {
		return "", "", ErrInventoryInvalid
	}

	seenKeys := make(map[string]struct{}, 8)
	var nameVal, descVal string
	var hasName, hasDesc bool

	for idx := 0; idx < len(fmLines); {
		line := fmLines[idx]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			idx++
			continue
		}
		if r, _ := utf8.DecodeRuneInString(line); unicode.IsSpace(r) {
			return "", "", ErrInventoryUnsupported
		}
		key, rest, ok := strings.Cut(line, ":")
		if !ok || !validFrontmatterKey(key) {
			return "", "", ErrInventoryUnsupported
		}
		if rest != "" {
			if opts.StrictDelimiters {
				if rest[0] != ' ' && rest[0] != '\t' {
					return "", "", ErrInventoryUnsupported
				}
			} else if r, _ := utf8.DecodeRuneInString(rest); !unicode.IsSpace(r) {
				return "", "", ErrInventoryUnsupported
			}
		}
		if _, dup := seenKeys[key]; dup {
			if key == "name" || key == "description" {
				return "", "", syntaxErr
			}
			return "", "", ErrInventoryUnsupported
		}
		seenKeys[key] = struct{}{}
		idx++

		if key != "name" && key != "description" {
			if opts.LenientAuxiliaryKeys {
				skipAuxiliaryBlock(fmLines, &idx, rest)
				continue
			}
			if key == "metadata" {
				return "", "", ErrInventoryUnsupported
			}
			if _, present, err := parseCoreScalarValue(rest, fmLines, &idx, opts); err != nil || !present {
				return "", "", ErrInventoryUnsupported
			}
			continue
		}

		val, present, err := parseCoreScalarValue(rest, fmLines, &idx, opts)
		if err != nil || (present && hasControlChar(val, true)) {
			if err != nil {
				return "", "", err
			}
			return "", "", ErrInventoryUnsupported
		}
		if key == "name" {
			nameVal, hasName = val, present
		} else {
			descVal, hasDesc = val, present
		}
	}
	if len(seenKeys) == 0 || !hasDesc {
		return "", "", ErrInventoryInvalid
	}
	resolvedName := fallbackName
	if hasName {
		if c := strings.Join(strings.Fields(nameVal), " "); c != "" {
			resolvedName = c
		}
	}
	resolvedDesc := strings.Join(strings.Fields(descVal), " ")
	if resolvedName == "" || utf8.RuneCountInString(resolvedName) > 64 || resolvedDesc == "" {
		return "", "", ErrInventoryInvalid
	}
	return resolvedName, resolvedDesc, nil
}

func matchDelimiter(line string, strictCol0, allowDot bool) bool {
	if strictCol0 {
		if len(line) > 0 && (line[0] == ' ' || line[0] == '\t') {
			return false
		}
		line = strings.TrimRight(line, " \t")
	} else {
		line = strings.Trim(line, " \t")
	}
	return line == "---" || (allowDot && line == "...")
}

func skipAuxiliaryBlock(lines []string, idx *int, rest string) {
	rt := strings.TrimSpace(rest)
	allowCol0Seq := rt == "" || strings.HasPrefix(rt, "#")
	for *idx < len(lines) {
		next := lines[*idx]
		nt := strings.TrimSpace(next)
		r, _ := utf8.DecodeRuneInString(next)
		if nt == "" || strings.HasPrefix(nt, "#") || unicode.IsSpace(r) ||
			(allowCol0Seq && isYAMLSeqLine(next)) {
			*idx++
			continue
		}
		break
	}
}

func parseCoreScalarValue(rest string, lines []string, idx *int, opts SkillFrontmatterOptions) (string, bool, error) {
	v := strings.TrimSpace(rest)
	if v == "" || (opts.AllowYAML12 && strings.HasPrefix(v, "#")) {
		return "", false, nil
	}
	switch v[0] {
	case '"', '\'':
		if v[0] == '\'' && !opts.AllowYAML12 {
			return "", false, ErrInventoryUnsupported
		}
		decoded, err := parseQuotedScalar(v, opts.AllowYAML12)
		return decoded, err == nil, err
	case '|', '>':
		if !opts.AllowYAML12 {
			return "", false, ErrInventoryUnsupported
		}
		return parseBlockScalar(v, lines, idx)
	}
	if !opts.AllowYAML12 {
		if v == "null" || v == "Null" || v == "NULL" || v == "~" {
			return "", false, nil
		}
		if strings.ContainsAny(v, "#[]{}&*!|>'\"%@`") || strings.Contains(v, ": ") ||
			strings.HasPrefix(v, "-") || strings.HasPrefix(v, "?") || strings.HasPrefix(v, ":") ||
			v == "true" || v == "false" || v == "yes" || v == "no" {
			return "", false, ErrInventoryUnsupported
		}
		if _, err := strconv.ParseFloat(v, 64); err == nil {
			return "", false, ErrInventoryUnsupported
		}
		return v, true, nil
	}
	if strings.ContainsRune("&*!%@`[{", rune(v[0])) {
		return "", false, ErrInventoryUnsupported
	}
	cleaned := stripYAMLPlainComment(v)
	switch cleaned {
	case "", "null", "Null", "NULL", "~":
		return "", false, nil
	}
	if strings.Contains(cleaned, ": ") || strings.HasSuffix(cleaned, ":") ||
		isYAMLSeqLine(cleaned) || cleaned == "?" ||
		strings.HasPrefix(cleaned, "? ") || strings.HasPrefix(cleaned, "?\t") {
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
		if indent == 0 {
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
	if len(parts) == 1 && isYAMLNonStringScalar(parts[0]) {
		return "", false, ErrInventoryUnsupported
	}
	return strings.Join(parts, " "), true, nil
}

func parseQuotedScalar(raw string, allowTrailingComment bool) (string, error) {
	var out, trailing string
	if raw[0] == '"' {
		data := []byte(raw)
		pos := 0
		span, ok := jsonscan.ScanJSONString(data, &pos)
		if !ok {
			return "", ErrInventoryUnsupported
		}
		decoded, ok := jsonscan.DecodeString(data, span)
		if !ok {
			return "", ErrInventoryUnsupported
		}
		out, trailing = decoded, raw[pos:]
	} else {
		var b strings.Builder
		closed := false
		for i := 1; i < len(raw); i++ {
			if raw[i] == '\'' {
				if i+1 < len(raw) && raw[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				out, trailing, closed = b.String(), raw[i+1:], true
				break
			}
			b.WriteByte(raw[i])
		}
		if !closed {
			return "", ErrInventoryUnsupported
		}
	}
	if trailing != "" {
		if !allowTrailingComment || (trailing[0] != ' ' && trailing[0] != '\t') {
			return "", ErrInventoryUnsupported
		}
		if trimmed := strings.TrimLeft(trailing, " \t"); trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			return "", ErrInventoryUnsupported
		}
	}
	return out, nil
}

func parseBlockScalar(header string, lines []string, idx *int) (string, bool, error) {
	tail := stripYAMLPlainComment(header)[1:]
	baseIndent, hasBase := 0, false
	seenChomp := false
	for i := 0; i < len(tail); i++ {
		c := tail[i]
		if (c == '-' || c == '+') && !seenChomp {
			seenChomp = true
		} else if c >= '1' && c <= '9' && !hasBase {
			baseIndent, hasBase = int(c-'0'), true
		} else {
			return "", false, ErrInventoryUnsupported
		}
	}
	var block []string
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
		if indent == 0 {
			break
		}
		if !hasBase {
			baseIndent, hasBase = indent, true
		} else if indent < baseIndent {
			return "", false, ErrInventoryUnsupported
		}
		block = append(block, next[baseIndent:])
		*idx++
	}
	joined := strings.TrimSpace(strings.Join(block, "\n"))
	return joined, joined != "", nil
}

func isYAMLNonStringScalar(v string) bool {
	switch v {
	case "true", "True", "TRUE", "false", "False", "FALSE",
		".inf", ".Inf", ".INF", "+.inf", "+.Inf", "+.INF", "-.inf", "-.Inf", "-.INF",
		".nan", ".NaN", ".NAN":
		return true
	}
	if oct, ok := strings.CutPrefix(v, "0o"); ok {
		return oct != "" && strings.Trim(oct, "01234567") == ""
	}
	if hx, ok := strings.CutPrefix(v, "0x"); ok {
		return hx != "" && strings.Trim(hx, "0123456789abcdefABCDEF") == ""
	}
	if strings.ContainsAny(v, "_iInNpP") {
		return false
	}
	_, err := strconv.ParseFloat(v, 64)
	return err == nil || errors.Is(err, strconv.ErrRange)
}

func stripYAMLPlainComment(v string) string {
	for i := 0; i < len(v); i++ {
		if v[i] == '#' && (i == 0 || v[i-1] == ' ' || v[i-1] == '\t') {
			return strings.TrimRight(v[:i], " \t")
		}
	}
	return strings.TrimRight(v, " \t")
}

func yamlLineIndent(line string) (int, error) {
	if strings.HasPrefix(line, "\t") {
		return 0, ErrInventoryUnsupported
	}
	return len(line) - len(strings.TrimLeft(line, " ")), nil
}

func isYAMLSeqLine(s string) bool {
	return s == "-" || strings.HasPrefix(s, "- ") || strings.HasPrefix(s, "-\t")
}

func hasControlChar(s string, allowAllSpace bool) bool {
	for _, r := range s {
		if !unicode.IsControl(r) {
			continue
		}
		if allowAllSpace && unicode.IsSpace(r) {
			continue
		}
		if !allowAllSpace && r == '\t' {
			continue
		}
		return true
	}
	return false
}

func validFrontmatterKey(k string) bool {
	if k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		letter := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'
		if i == 0 && !letter {
			return false
		}
		if !letter && !(c >= '0' && c <= '9') && c != '-' {
			return false
		}
	}
	return true
}
