package search

import (
	"bytes"
	"sort"
	"unicode/utf8"

	"evertrace/internal/model"
	"evertrace/internal/security"
)

// PreparedQuery holds the redacted query text, filtered facets, and record of
// any facets stripped because they touched or matched a detected secret.
type PreparedQuery struct {
	Text            string
	Facets          QueryFacetSet
	ProtectedFacets []ProtectedFacet
}

type byteRange struct {
	start int
	end   int
}

// PrepareProtectedQuery redacts detected secrets (including every whole-token
// repeat of any detected secret value across raw), rejects secrets inside
// applicability context text bindings, strips secret-touching facet values,
// and downgrades ParseStatus Complete -> Partial when any facet is protected.
func PrepareProtectedQuery(raw string, facets QueryFacetSet, key *security.DeviceKey) (*PreparedQuery, error) {
	if len(raw) == 0 || len(raw) > MaxQueryBytes || !utf8.ValidString(raw) {
		return nil, ErrInvalidQuery
	}
	if err := facets.Validate(); err != nil {
		return nil, err
	}

	rawBytes := []byte(raw)
	payload := security.Protect(rawBytes, key)
	ranges := knownSecretRanges(rawBytes, payload.Spans)

	var out bytes.Buffer
	out.Grow(len(rawBytes))
	offset := 0
	for _, r := range ranges {
		out.Write(rawBytes[offset:r.start])
		out.WriteString(security.RedactionToken)
		offset = r.end
	}
	out.Write(rawBytes[offset:])
	protectedText := out.String()
	if !utf8.ValidString(protectedText) || len(protectedText) > MaxQueryBytes {
		return nil, ErrInvalidQuery
	}

	isProtectedValue := func(value string) bool {
		valBytes := []byte(value)
		own := security.Protect(valBytes, key)
		if !bytes.Equal(own.Protected, valBytes) {
			return true
		}
		if touchesSecretRange(rawBytes, valBytes, ranges) {
			return true
		}
		for _, span := range payload.Spans {
			secret := rawBytes[span.Start:span.End]
			if hasTokenMatch(valBytes, secret) {
				return true
			}
		}
		return false
	}

	nextFacets := facets.Clone()
	if nextFacets.RecordStates != nil && nextFacets.RecordStates.ApplicabilityContext != nil {
		ctxStates := []*model.ConstraintState{&nextFacets.RecordStates.ApplicabilityContext.Current}
		if nextFacets.RecordStates.ApplicabilityContext.Previous != nil {
			ctxStates = append(ctxStates, nextFacets.RecordStates.ApplicabilityContext.Previous)
		}
		for _, st := range ctxStates {
			for _, binding := range st.Bindings {
				if binding.Value.Kind == model.ConstraintValueText && isProtectedValue(binding.Value.Text) {
					return nil, ErrInvalidQuery
				}
			}
		}
	}

	var protectedFacets []ProtectedFacet
	filterSlice := func(kind ProtectedFacetKind, vals []string) []string {
		if len(vals) == 0 {
			return vals
		}
		retained := make([]string, 0, len(vals))
		for pos, v := range vals {
			if isProtectedValue(v) {
				protectedFacets = append(protectedFacets, ProtectedFacet{
					Kind:     kind,
					Position: uint16(pos),
				})
			} else {
				retained = append(retained, v)
			}
		}
		return retained
	}

	nextFacets.ExactIdentifiers = filterSlice(ProtectedFacetExactIdentifier, nextFacets.ExactIdentifiers)
	nextFacets.ConditionLiterals = filterSlice(ProtectedFacetConditionLiteral, nextFacets.ConditionLiterals)
	nextFacets.ExplicitExclusions = filterSlice(ProtectedFacetExclusion, nextFacets.ExplicitExclusions)
	nextFacets.RelationRequirements = filterSlice(ProtectedFacetRelation, nextFacets.RelationRequirements)

	if len(protectedFacets) > 0 && nextFacets.ParseStatus == FacetParseComplete {
		nextFacets.ParseStatus = FacetParsePartial
	}
	return &PreparedQuery{
		Text:            protectedText,
		Facets:          nextFacets,
		ProtectedFacets: protectedFacets,
	}, nil
}

// VerifyProtectedFilters enforces that redacting rawInput via security.Protect
// still parses back to the exact same ExplicitSearchFilters declared on rawInput.
// Any discrepancy fails closed so a secret inside a filter clause cannot silently
// alter search semantics.
func VerifyProtectedFilters(rawInput string, declared *ExplicitSearchFilters, key *security.DeviceKey) bool {
	if declared == nil {
		return true
	}
	protected := security.Protect([]byte(rawInput), key)
	if !utf8.Valid(protected.Protected) {
		return false
	}
	_, parsed, err := ParseExplicitSearchFilters(string(protected.Protected))
	if err != nil || parsed == nil {
		return false
	}
	return parsed.Equal(*declared)
}

// RedactOutputText runs deterministic secret redaction on outbound text.
func RedactOutputText(text string, key *security.DeviceKey) string {
	if text == "" {
		return ""
	}
	res := security.Protect([]byte(text), key)
	if len(res.Spans) == 0 {
		return text
	}
	return string(res.Protected)
}

func knownSecretRanges(raw []byte, spans []security.RedactionSpan) []byteRange {
	if len(spans) == 0 {
		return nil
	}
	uniqueSecrets := make(map[string]struct{}, len(spans))
	ranges := make([]byteRange, 0, len(spans)*2)
	for _, span := range spans {
		if span.Start < 0 || span.End > len(raw) || span.Start >= span.End {
			continue
		}
		ranges = append(ranges, byteRange{start: span.Start, end: span.End})
		uniqueSecrets[string(raw[span.Start:span.End])] = struct{}{}
	}
	for secretStr := range uniqueSecrets {
		secret := []byte(secretStr)
		for _, pos := range findTokenStarts(raw, secret) {
			ranges = append(ranges, byteRange{start: pos, end: pos + len(secret)})
		}
	}
	sort.Slice(ranges, func(i, j int) bool {
		if ranges[i].start != ranges[j].start {
			return ranges[i].start < ranges[j].start
		}
		return ranges[i].end < ranges[j].end
	})
	merged := make([]byteRange, 0, len(ranges))
	for _, r := range ranges {
		if n := len(merged); n > 0 && r.start <= merged[n-1].end {
			if r.end > merged[n-1].end {
				merged[n-1].end = r.end
			}
		} else {
			merged = append(merged, r)
		}
	}
	return merged
}

func isTokenWordByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '-' || b >= 128
}

func findTokenStarts(text, value []byte) []int {
	if len(value) == 0 || len(value) > len(text) {
		return nil
	}
	var out []int
	for pos := 0; pos <= len(text)-len(value); {
		rel := bytes.Index(text[pos:], value)
		if rel < 0 {
			break
		}
		start := pos + rel
		end := start + len(value)
		leftOK := start == 0 || !isTokenWordByte(text[start-1])
		rightOK := end == len(text) || !isTokenWordByte(text[end])
		if leftOK && rightOK {
			out = append(out, start)
		}
		pos = start + 1
	}
	return out
}

func hasTokenMatch(text, value []byte) bool {
	if len(value) == 0 || len(value) > len(text) {
		return false
	}
	for pos := 0; pos <= len(text)-len(value); {
		rel := bytes.Index(text[pos:], value)
		if rel < 0 {
			return false
		}
		start := pos + rel
		end := start + len(value)
		leftOK := start == 0 || !isTokenWordByte(text[start-1])
		rightOK := end == len(text) || !isTokenWordByte(text[end])
		if leftOK && rightOK {
			return true
		}
		pos = start + 1
	}
	return false
}

func touchesSecretRange(raw, value []byte, ranges []byteRange) bool {
	if len(value) == 0 || len(ranges) == 0 || len(value) > len(raw) {
		return false
	}
	for pos := 0; pos <= len(raw)-len(value); {
		rel := bytes.Index(raw[pos:], value)
		if rel < 0 {
			return false
		}
		start := pos + rel
		end := start + len(value)
		for _, r := range ranges {
			if start < r.end && end > r.start {
				return true
			}
		}
		pos = start + 1
	}
	return false
}
