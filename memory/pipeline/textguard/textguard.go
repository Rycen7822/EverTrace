package textguard

import (
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/core/codec"
	"evertrace/core/model"
)

var PlaceholderValues = []string{
	"",
	"string",
	"str",
	"text",
	"value",
	"values",
	"placeholder",
	"todo",
	"tbd",
	"tbc",
	"n a",
	"na",
	"none",
	"null",
	"nil",
	"undefined",
	"empty",
	"lorem ipsum",
	"etc",
	"xxx",
	"foo",
	"bar",
	"example",
	"sample",
	"dummy",
	"略",
	"详见上文",
	"待补充",
	"待完善",
	"暂无",
	"无",
}

var SelfDeclaredMarkers = []string{
	"to be filled",
	"to be added later",
	"to be completed later",
	"to be written later",
	"to be expanded later",
	"placeholder skill",
	"placeholder procedure",
	"placeholder entry",
	"placeholder description",
	"lorem ipsum",
	"kebab-case identifier",
	"concise single-line string",
	"detailed plain text",
}

var SelfDeclaredPrefixes = []string{
	"todo:",
	"tbd:",
	"tbc:",
	"fixme:",
	"待补充",
	"待完善",
}

var OpaqueRefPrefixes = []string{
	"obs:",
	"src:",
	"sdig:",
	"atom:",
	"proc:",
	"prop:",
	"repo:",
	"wt:",
	"ep:",
	"task:",
	"ws:",
}

var placeholderSet = func() map[string]struct{} {
	m := make(map[string]struct{}, len(PlaceholderValues))
	for _, v := range PlaceholderValues {
		m[v] = struct{}{}
	}
	return m
}()

func IsCJK(r rune) bool {
	return (r >= 0x4E00 && r <= 0x9FFF) ||
		(r >= 0x3400 && r <= 0x4DBF) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0x3040 && r <= 0x30FF) ||
		(r >= 0xAC00 && r <= 0xD7AF)
}

func isASCIIWordRune(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-'
}

func FeatureSet(text string) map[string]struct{} {
	out := make(map[string]struct{})
	var asciiBuf strings.Builder
	var cjkRun []rune

	flushASCII := func() {
		if asciiBuf.Len() >= 2 {
			out[asciiBuf.String()] = struct{}{}
		}
		asciiBuf.Reset()
	}
	flushCJK := func() {
		if len(cjkRun) == 1 {
			out[string(cjkRun[0])] = struct{}{}
		} else if len(cjkRun) > 1 {
			for i := 0; i+1 < len(cjkRun); i++ {
				out[string([]rune{cjkRun[i], cjkRun[i+1]})] = struct{}{}
			}
		}
		cjkRun = cjkRun[:0]
	}

	for _, r := range text {
		if isASCIIWordRune(r) {
			flushCJK()
			if r >= 'A' && r <= 'Z' {
				r += 'a' - 'A'
			}
			asciiBuf.WriteRune(r)
		} else if IsCJK(r) {
			flushASCII()
			cjkRun = append(cjkRun, r)
		} else {
			flushASCII()
			flushCJK()
		}
	}
	flushASCII()
	flushCJK()
	return out
}

func LexicalSimilarity(left, right map[string]struct{}) float64 {
	if len(left) == 0 || len(right) == 0 {
		return 0
	}
	small, large := left, right
	if len(small) > len(large) {
		small, large = large, small
	}
	inter := 0
	for k := range small {
		if _, ok := large[k]; ok {
			inter++
		}
	}
	if inter == 0 {
		return 0
	}
	interF := float64(inter)
	unionF := float64(len(left) + len(right) - inter)
	minF := float64(len(small))
	return 0.5*(interF/unionF) + 0.5*(interF/minF)
}

func FloorCharBoundary(s string, idx int) int {
	if idx >= len(s) {
		return len(s)
	}
	if idx <= 0 {
		return 0
	}
	for idx > 0 && !utf8.RuneStart(s[idx]) {
		idx--
	}
	return idx
}

func CeilCharBoundary(s string, idx int) int {
	if idx <= 0 {
		return 0
	}
	if idx >= len(s) {
		return len(s)
	}
	for idx < len(s) && !utf8.RuneStart(s[idx]) {
		idx++
	}
	return idx
}

func TruncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || s == "" {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	return s[:FloorCharBoundary(s, maxBytes)]
}

func TruncateUTF8Snippet(s string, maxBytes int) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) <= maxBytes {
		return trimmed
	}
	prefix := strings.TrimRight(TruncateUTF8(trimmed, maxBytes), " \t\r\n")
	return prefix + "..."
}

func CleanSingleLine(raw string) string {
	if raw == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if unicode.IsControl(r) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func SanitizeSingleLine(raw string, maxBytes int) string {
	if maxBytes <= 0 || raw == "" {
		return ""
	}
	compact := CleanSingleLine(raw)
	if len(compact) <= maxBytes {
		return compact
	}
	return strings.TrimRightFunc(TruncateUTF8(compact, maxBytes), unicode.IsSpace)
}

func BoundedHeadTail(clean, marker string, maxBytes, minMargin, headBudget int) (string, bool) {
	if len(clean) <= maxBytes {
		return clean, false
	}
	if maxBytes <= len(marker)+minMargin {
		end := FloorCharBoundary(clean, maxBytes)
		return strings.TrimRightFunc(clean[:end], unicode.IsSpace), true
	}
	contentBudget := maxBytes - len(marker)
	if headBudget < 0 {
		headBudget = 0
	} else if headBudget > contentBudget {
		headBudget = contentBudget
	}
	tailBudget := contentBudget - headBudget
	headEnd := FloorCharBoundary(clean, min(headBudget, len(clean)))
	tailStart := CeilCharBoundary(clean, max(len(clean)-tailBudget, 0))
	head := strings.TrimRightFunc(clean[:headEnd], unicode.IsSpace)
	tail := strings.TrimLeftFunc(clean[tailStart:], unicode.IsSpace)
	var out strings.Builder
	out.Grow(len(head) + len(marker) + len(tail))
	out.WriteString(head)
	out.WriteString(marker)
	out.WriteString(tail)
	return out.String(), true
}

func SatAddU32(a, b uint32) uint32 {
	if math.MaxUint32-a < b {
		return math.MaxUint32
	}
	return a + b
}

func SatAddI64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

func AtomSearchText(value model.AtomValue) string {
	obj := ""
	if value.Object != nil {
		obj = *value.Object
	}
	return value.Subject + " " + value.Predicate + " " + obj + " " + value.Text
}

func ProcedureSearchText(draft model.ProcedureDraft) string {
	return draft.Title + " " + draft.Summary + " " +
		strings.Join(draft.Actions.Stages, " ") + " " +
		strings.Join(draft.Pitfalls, " ")
}

func NormalizeAtomValue(v *model.AtomValue) {
	if v == nil {
		return
	}
	v.Text = SanitizeSingleLine(v.Text, model.MaxAtomValueTextBytes)
	v.Subject = SanitizeSingleLine(v.Subject, model.MaxAtomShortTextBytes)
	v.Predicate = SanitizeSingleLine(v.Predicate, model.MaxAtomShortTextBytes)
	if v.Object != nil {
		clean := SanitizeSingleLine(*v.Object, model.MaxAtomShortTextBytes)
		if clean == "" {
			v.Object = nil
		} else {
			v.Object = &clean
		}
	}
	quals := make(codec.NonNilSlice[model.SemanticQualifier], 0, len(v.Qualifiers))
	for _, q := range v.Qualifiers {
		name := SanitizeSingleLine(q.Name, model.MaxAtomShortTextBytes)
		val := SanitizeSingleLine(q.Value, model.MaxAtomShortTextBytes)
		if name != "" && val != "" {
			quals = append(quals, model.SemanticQualifier{Name: name, Value: val})
		}
	}
	slices.SortFunc(quals, func(a, b model.SemanticQualifier) int { return a.Compare(b) })
	quals = slices.Compact(quals)
	if len(quals) > model.MaxAtomQualifiers {
		quals = quals[:model.MaxAtomQualifiers]
	}
	v.Qualifiers = quals
	if v.CriticalRevisionRefs == nil {
		v.CriticalRevisionRefs = codec.NonNilSlice[model.RevisionID]{}
	}
}

func normalizeProcedureTextList(items []string, maxBytes int) codec.NonNilSlice[string] {
	out := make(codec.NonNilSlice[string], 0, len(items))
	for _, item := range items {
		clean := SanitizeSingleLine(item, maxBytes)
		if clean != "" {
			out = append(out, clean)
		}
		if len(out) >= model.MaxProcedureItems {
			break
		}
	}
	return out
}

func NormalizeProcedureDraft(draft *model.ProcedureDraft) {
	if draft == nil {
		return
	}
	draft.Title = SanitizeSingleLine(draft.Title, model.MaxProcedureTextBytes)
	draft.Summary = SanitizeSingleLine(draft.Summary, model.MaxProcedureTextBytes)
	draft.When.Stage = SanitizeSingleLine(draft.When.Stage, model.MaxProcedureTextBytes)
	draft.When.Goals = normalizeProcedureTextList(draft.When.Goals, model.MaxProcedureTextBytes)
	draft.When.Targets = normalizeProcedureTextList(draft.When.Targets, model.MaxProcedureTextBytes)
	draft.When.Signals = normalizeProcedureTextList(draft.When.Signals, model.MaxProcedureTextBytes)
	draft.When.Requires = normalizeProcedureTextList(draft.When.Requires, model.MaxProcedureTextBytes)
	draft.When.Excludes = normalizeProcedureTextList(draft.When.Excludes, model.MaxProcedureTextBytes)
	draft.Actions.Stages = normalizeProcedureTextList(draft.Actions.Stages, model.MaxProcedureTextBytes)
	draft.Actions.Avoid = normalizeProcedureTextList(draft.Actions.Avoid, model.MaxProcedureTextBytes)

	branches := make(codec.NonNilSlice[model.ProcedureBranch], 0, len(draft.Actions.Branches))
	for _, b := range draft.Actions.Branches {
		label := SanitizeSingleLine(b.Label, model.MaxProcedureTextBytes)
		stages := normalizeProcedureTextList(b.Stages, model.MaxProcedureTextBytes)
		if label == "" || len(stages) == 0 {
			continue
		}
		branches = append(branches, model.ProcedureBranch{
			Label:     label,
			Condition: model.SanitizeLLMProcedureConstraint(b.Condition, true),
			Stages:    stages,
		})
		if len(branches) >= model.MaxProcedureItems {
			break
		}
	}
	draft.Actions.Branches = branches

	draft.Done.Success = normalizeProcedureTextList(draft.Done.Success, model.MaxProcedureTextBytes)
	draft.Done.Abort = normalizeProcedureTextList(draft.Done.Abort, model.MaxProcedureTextBytes)
	draft.Done.Verify = normalizeProcedureTextList(draft.Done.Verify, model.MaxProcedureTextBytes)
	draft.Pitfalls = normalizeProcedureTextList(draft.Pitfalls, model.MaxProcedureTextBytes)

	draft.ApplicabilityExpr = model.SanitizeLLMProcedureConstraint(draft.ApplicabilityExpr, true)
	draft.AvoidExpr = model.SanitizeLLMProcedureConstraint(draft.AvoidExpr, false)
	draft.CompletionExpr = model.SanitizeLLMProcedureConstraint(draft.CompletionExpr, false)

	if draft.EvidenceRefs == nil {
		draft.EvidenceRefs = codec.NonNilSlice[string]{}
	}
	if draft.SupportRevisionRefs == nil {
		draft.SupportRevisionRefs = codec.NonNilSlice[model.RevisionID]{}
	}
}

func isUnicodeAlnum(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsNumber(r)
}

func isASCIIDigit(r rune) bool {
	return r >= '0' && r <= '9'
}

func isASCIIAlpha(r rune) bool {
	return (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
}

func isASCIIAlnum(r rune) bool {
	return isASCIIAlpha(r) || isASCIIDigit(r)
}

func ContentWordCount(text string) int {
	count := 0
	for _, raw := range strings.Fields(text) {
		inWord := false
		for _, r := range raw {
			if IsCJK(r) {
				if inWord {
					count++
					inWord = false
				}
				count++
			} else if isUnicodeAlnum(r) {
				inWord = true
			} else if inWord {
				count++
				inWord = false
			}
		}
		if inWord {
			count++
		}
	}
	return count
}

func normalizedPhrase(text string) string {
	var out strings.Builder
	out.Grow(len(text))
	prevSpace := true
	for _, r := range text {
		if isUnicodeAlnum(r) || IsCJK(r) {
			out.WriteRune(unicode.ToLower(r))
			prevSpace = false
		} else if !prevSpace {
			out.WriteByte(' ')
			prevSpace = true
		}
	}
	return strings.TrimSpace(out.String())
}

func IsPlaceholderText(text string, minWords int) bool {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return true
	}
	words := ContentWordCount(trimmed)
	if words < minWords {
		return true
	}
	if _, ok := placeholderSet[normalizedPhrase(trimmed)]; ok {
		return true
	}
	if words <= 20 {
		lower := strings.ToLower(trimmed)
		for _, m := range SelfDeclaredMarkers {
			if strings.Contains(lower, m) {
				return true
			}
		}
		for _, p := range SelfDeclaredPrefixes {
			if strings.HasPrefix(lower, p) {
				return true
			}
		}
	}
	return false
}

func ValidateAtomValueQuality(value model.AtomValue) bool {
	return !IsPlaceholderText(value.Subject, 1) && !IsPlaceholderText(value.Text, 3)
}

func ValidateProcedureContentQuality(draft model.ProcedureDraft) bool {
	if IsPlaceholderText(draft.Title, 2) || IsPlaceholderText(draft.Summary, 3) || len(draft.Actions.Stages) == 0 {
		return false
	}
	for _, stage := range draft.Actions.Stages {
		if IsPlaceholderText(stage, 2) {
			return false
		}
	}
	return true
}

func stripThousandsCommas(text string) string {
	runes := []rune(text)
	var out strings.Builder
	out.Grow(len(text))
	for i, r := range runes {
		if r == ',' && i > 0 && i+1 < len(runes) && isASCIIDigit(runes[i-1]) && isASCIIDigit(runes[i+1]) {
			continue
		}
		out.WriteRune(r)
	}
	return out.String()
}

func normalizeForMatch(text string) string {
	noCommas := stripThousandsCommas(strings.ToLower(text))
	var out strings.Builder
	out.Grow(len(noCommas))
	prevSpace := true
	for _, r := range noCommas {
		if r == '`' {
			r = ' '
		}
		if unicode.IsSpace(r) {
			if !prevSpace {
				out.WriteByte(' ')
				prevSpace = true
			}
		} else {
			out.WriteRune(r)
			prevSpace = false
		}
	}
	return strings.TrimSpace(out.String())
}

func isTokenDelimiter(r rune) bool {
	if IsCJK(r) {
		return true
	}
	switch r {
	case '(', ')', '[', ']', '{', '}', '<', '>', '"', '\'', ';', ',', '，', '。', '；', '（', '）':
		return true
	default:
		return false
	}
}

func matchTokens(normalized string) map[string]struct{} {
	out := make(map[string]struct{})
	for _, part := range strings.FieldsFunc(normalized, func(r rune) bool {
		return unicode.IsSpace(r) || isTokenDelimiter(r)
	}) {
		clean := strings.TrimFunc(part, func(r rune) bool {
			return r == '.' || r == ':' || r == '!' || r == '?' || r == '`'
		})
		if clean != "" {
			out[clean] = struct{}{}
		}
		for _, sub := range strings.FieldsFunc(clean, func(r rune) bool {
			return !isUnicodeAlnum(r) && r != '_' && r != '-'
		}) {
			if sub != "" {
				out[sub] = struct{}{}
			}
		}
	}
	return out
}

func isLeadingListMarker(rawToken string, tokenIdxInLine int) bool {
	if tokenIdxInLine != 0 {
		return false
	}
	stripped := strings.TrimLeft(rawToken, "(")
	if stripped == "" {
		return false
	}
	last := stripped[len(stripped)-1]
	if last != '.' && last != ')' {
		return false
	}
	prefix := stripped[:len(stripped)-1]
	if len(prefix) == 0 || len(prefix) > 3 {
		return false
	}
	for _, r := range prefix {
		if !isASCIIDigit(r) {
			return false
		}
	}
	return true
}

func looksLikeSlashAlternative(clean string) bool {
	if strings.ContainsRune(clean, '.') || strings.Count(clean, "/") != 1 {
		return false
	}
	left, right, ok := strings.Cut(clean, "/")
	if !ok || len(left) == 0 || len(right) == 0 || len(left) > 16 || len(right) > 16 {
		return false
	}
	for _, r := range left {
		if !isASCIIAlpha(r) {
			return false
		}
	}
	for _, r := range right {
		if !isASCIIAlpha(r) {
			return false
		}
	}
	return true
}

func isOpaqueRef(clean string) bool {
	for _, p := range OpaqueRefPrefixes {
		if strings.HasPrefix(clean, p) {
			return true
		}
	}
	return false
}

func countASCIIAlnum(s string) int {
	n := 0
	for _, r := range s {
		if isASCIIAlnum(r) {
			n++
		}
	}
	return n
}

func isTechnicalSpecific(clean string) bool {
	if clean == "" || isOpaqueRef(clean) {
		return false
	}
	if len(clean) == 1 {
		return isASCIIDigit(rune(clean[0]))
	}
	if strings.HasPrefix(clean, "--") && len(clean) >= 4 {
		allOK := true
		for _, r := range clean[2:] {
			if !isASCIIAlnum(r) && r != '-' && r != '_' {
				allOK = false
				break
			}
		}
		if allOK {
			return true
		}
	}
	if strings.Contains(clean, "::") {
		return countASCIIAlnum(clean) >= 3
	}
	if strings.ContainsRune(clean, '_') {
		return countASCIIAlnum(clean) >= 3
	}
	if strings.ContainsRune(clean, '/') && !looksLikeSlashAlternative(clean) {
		nonEmpty := 0
		hasAlnum := false
		for _, part := range strings.Split(clean, "/") {
			if part == "" {
				continue
			}
			nonEmpty++
			if countASCIIAlnum(part) > 0 {
				hasAlnum = true
			}
		}
		if nonEmpty >= 2 && hasAlnum {
			return true
		}
	}
	hasDigit := false
	allAllowed := true
	for _, r := range clean {
		if isASCIIDigit(r) {
			hasDigit = true
		}
		if !isASCIIAlnum(r) && r != '.' && r != ':' && r != '-' && r != '_' && r != '/' && r != '%' && r != '+' {
			allAllowed = false
			break
		}
	}
	return hasDigit && allAllowed
}

func ExtractTechnicalSpecifics(text string) map[string]struct{} {
	specifics := make(map[string]struct{})
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		noCommas := stripThousandsCommas(line)
		for idx, raw := range strings.Fields(noCommas) {
			if isLeadingListMarker(raw, idx) {
				continue
			}
			for _, seg := range strings.FieldsFunc(raw, isTokenDelimiter) {
				isBackticked := strings.HasPrefix(seg, "`") && strings.HasSuffix(seg, "`") && len(seg) > 2
				clean := strings.ToLower(strings.TrimFunc(seg, func(r rune) bool {
					return r == '`' || r == '.' || r == ':' || r == '!' || r == '?'
				}))
				if clean == "" || isOpaqueRef(clean) {
					continue
				}
				if isTechnicalSpecific(clean) || (isBackticked && len(clean) <= 64 && countASCIIAlnum(clean) >= 3) {
					specifics[clean] = struct{}{}
				}
			}
		}
	}
	return specifics
}

func isAllASCIIDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !isASCIIDigit(r) {
			return false
		}
	}
	return true
}

func specificPresent(specific, normNew string, newTokens map[string]struct{}) bool {
	if len(specific) <= 3 && isAllASCIIDigits(specific) {
		_, ok := newTokens[specific]
		return ok
	}
	if _, ok := newTokens[specific]; ok {
		return true
	}
	return strings.Contains(normNew, specific)
}

func MissingMergeSpecifics(sources []string, merged string) []string {
	expected := make(map[string]struct{})
	for _, src := range sources {
		for k := range ExtractTechnicalSpecifics(src) {
			expected[k] = struct{}{}
		}
	}
	if len(expected) == 0 {
		return nil
	}
	normNew := normalizeForMatch(merged)
	newTokens := matchTokens(normNew)
	var missing []string
	for spec := range expected {
		if !specificPresent(spec, normNew, newTokens) {
			missing = append(missing, spec)
		}
	}
	slices.Sort(missing)
	return missing
}

func AtomFullText(value model.AtomValue) string {
	parts := make([]string, 0, 4+2*len(value.Qualifiers))
	parts = append(parts, value.Subject, value.Predicate)
	if value.Object != nil {
		parts = append(parts, *value.Object)
	}
	parts = append(parts, value.Text)
	for _, q := range value.Qualifiers {
		parts = append(parts, q.Name, q.Value)
	}
	return strings.Join(parts, "\n")
}

func ProcedureFullText(draft model.ProcedureDraft) string {
	parts := make([]string, 0, 16)
	parts = append(parts, draft.Title, draft.Summary)
	parts = append(parts, draft.When.Goals...)
	parts = append(parts, draft.When.Signals...)
	parts = append(parts, draft.When.Targets...)
	parts = append(parts, draft.When.Requires...)
	parts = append(parts, draft.When.Excludes...)
	parts = append(parts, draft.Actions.Stages...)
	for _, b := range draft.Actions.Branches {
		parts = append(parts, b.Label)
		parts = append(parts, b.Stages...)
	}
	parts = append(parts, draft.Actions.Avoid...)
	parts = append(parts, draft.Done.Success...)
	parts = append(parts, draft.Done.Abort...)
	parts = append(parts, draft.Done.Verify...)
	parts = append(parts, draft.Pitfalls...)
	return strings.Join(parts, "\n")
}

func AtomRefineStripsAllAnchors(oldVal, newVal model.AtomValue) bool {
	oldText := AtomFullText(oldVal)
	oldSpecs := ExtractTechnicalSpecifics(oldText)
	if len(oldSpecs) < 2 {
		return false
	}
	missing := MissingMergeSpecifics([]string{oldText}, AtomFullText(newVal))
	return len(missing) == len(oldSpecs)
}

func wordFeatureSet(text string) map[string]struct{} {
	norm := normalizedPhrase(text)
	out := make(map[string]struct{})
	var buf strings.Builder
	flush := func() {
		if buf.Len() > 0 {
			out[buf.String()] = struct{}{}
			buf.Reset()
		}
	}
	for _, r := range norm {
		if IsCJK(r) {
			flush()
			out[string(r)] = struct{}{}
		} else if isUnicodeAlnum(r) {
			buf.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

func jaccard(a, b map[string]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func ProcedureRewriteCollapsesContent(oldProc, newProc model.ProcedureDraft) bool {
	if len(oldProc.Actions.Stages) < 2 {
		return false
	}
	type candidate struct {
		norm  string
		feats map[string]struct{}
	}
	newCandidates := make([]candidate, 0, len(newProc.Actions.Stages)+len(newProc.Pitfalls))
	for _, s := range newProc.Actions.Stages {
		newCandidates = append(newCandidates, candidate{normalizedPhrase(s), wordFeatureSet(s)})
	}
	for _, b := range newProc.Actions.Branches {
		for _, s := range b.Stages {
			newCandidates = append(newCandidates, candidate{normalizedPhrase(s), wordFeatureSet(s)})
		}
	}
	for _, p := range newProc.Pitfalls {
		newCandidates = append(newCandidates, candidate{normalizedPhrase(p), wordFeatureSet(p)})
	}

	dropped := 0
	for _, stage := range oldProc.Actions.Stages {
		norm := normalizedPhrase(stage)
		feats := wordFeatureSet(stage)
		if len(feats) < 3 {
			continue
		}
		kept := false
		for _, c := range newCandidates {
			if (norm != "" && strings.Contains(c.norm, norm)) || jaccard(feats, c.feats) >= 0.45 {
				kept = true
				break
			}
		}
		if !kept {
			dropped++
		}
	}
	if dropped*2 <= len(oldProc.Actions.Stages) {
		return false
	}
	oldStageWords := ContentWordCount(strings.Join(oldProc.Actions.Stages, "\n"))
	newStageWords := ContentWordCount(strings.Join(newProc.Actions.Stages, "\n"))
	if newStageWords*10 >= oldStageWords*6 {
		return false
	}
	oldText := ProcedureFullText(oldProc)
	oldSpecs := ExtractTechnicalSpecifics(oldText)
	if len(oldSpecs) == 0 {
		return true
	}
	missing := MissingMergeSpecifics([]string{oldText}, ProcedureFullText(newProc))
	return len(missing)*2 >= len(oldSpecs)
}
