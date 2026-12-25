package llm

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/codec"
	"evertrace/internal/model"
)

// ============================================================================
// All 6 Lenient JSON Parser Normalizers (Commit 6bc009dc)
// + Constraint IR Unwrapping + Strict Root DisallowUnknownFields
// ============================================================================

// 1. StripJSONCodeFence strips leading ```[lang]\n and trailing ``` Markdown
// code fences while preserving surrounding-trimmed plain JSON intact.
func StripJSONCodeFence(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if rest, ok := strings.CutPrefix(trimmed, "```"); ok {
		if _, body, hasNL := strings.Cut(rest, "\n"); hasNL {
			bodyTrimEnd := strings.TrimRightFunc(body, unicode.IsSpace)
			if inner, hasClose := strings.CutSuffix(bodyTrimEnd, "```"); hasClose {
				return strings.TrimSpace(inner)
			}
		}
	}
	return trimmed
}

// 2. UnwrapJSONRoot strips Markdown code fences, validates strict UTF-8 /
// single-value / no-duplicate-key JSON syntax, and if the root is a single-key
// object {"response": {...}} whose value is a JSON object, returns the inner
// object bytes. Any sibling key (e.g. {"response": {...}, "authority": ...})
// is preserved so root strict unmarshaling rejects it.
func UnwrapJSONRoot(content string) ([]byte, error) {
	stripped := []byte(StripJSONCodeFence(content))
	if !utf8.Valid(stripped) {
		return nil, ErrSchema
	}
	// Validate strict syntax (no duplicate keys, no trailing tokens, valid UTF-8).
	if err := validateStrictJSON(stripped); err != nil {
		return nil, err
	}
	if firstNonSpace(stripped) != '{' {
		return stripped, nil
	}
	entries, err := decodeStrictObjectEntries(stripped)
	if err != nil {
		return nil, err
	}
	if len(entries) == 1 && entries[0].key == "response" && firstNonSpace(entries[0].val) == '{' {
		return entries[0].val, nil
	}
	return stripped, nil
}

// 3. FlexSlice implements seq_or_single_or_null:
//   - null -> []
//   - {} (empty object) -> []
//   - [...] -> [...] (each element decoded strictly)
//   - single element T -> [T] (decoded strictly; unknown fields rejected)
type FlexSlice[T any] []T

func (s *FlexSlice[T]) UnmarshalJSON(data []byte) error {
	if !utf8.Valid(data) {
		return codec.ErrInvalidUTF8
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*s = make([]T, 0)
		return nil
	}
	switch trimmed[0] {
	case '[':
		var items []T
		if err := codec.UnmarshalStrict(trimmed, &items); err != nil {
			return err
		}
		if items == nil {
			items = make([]T, 0)
		}
		*s = FlexSlice[T](items)
		return nil
	case '{':
		entries, err := decodeStrictObjectEntries(trimmed)
		if err != nil {
			return err
		}
		if len(entries) == 0 {
			*s = make([]T, 0)
			return nil
		}
		var single T
		if err := codec.UnmarshalStrict(trimmed, &single); err != nil {
			return err
		}
		*s = FlexSlice[T]{single}
		return nil
	default:
		var single T
		if err := codec.UnmarshalStrict(trimmed, &single); err != nil {
			return err
		}
		*s = FlexSlice[T]{single}
		return nil
	}
}

// 4. NormalizeAtomKind lowercases and maps LLM synonym aliases:
// "pitfall" | "gotcha" -> "failure", "preference" | "convention" | "rule" -> "constraint".
func NormalizeAtomKind(raw string) (model.AtomKind, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "pitfall", "gotcha":
		return model.AtomKindFailure, nil
	case "preference", "convention", "rule":
		return model.AtomKindConstraint, nil
	default:
		kind := model.AtomKind(norm)
		if !kind.Valid() {
			return "", fmt.Errorf("%w: unknown atom_kind %q", ErrSchema, raw)
		}
		return kind, nil
	}
}

type normalizedAtomKind model.AtomKind

func (k *normalizedAtomKind) UnmarshalJSON(data []byte) error {
	var raw string
	if err := codec.UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	norm, err := NormalizeAtomKind(raw)
	if err != nil {
		return err
	}
	*k = normalizedAtomKind(norm)
	return nil
}

// NormalizeCompleteness maps case-insensitive "complete"|"partial"|"unknown"|""|null.
func NormalizeCompleteness(raw *string) (model.SemanticCompleteness, error) {
	if raw == nil {
		return model.CompletenessUnknown, nil
	}
	switch strings.ToLower(strings.TrimSpace(*raw)) {
	case "complete":
		return model.CompletenessComplete, nil
	case "partial":
		return model.CompletenessPartial, nil
	case "unknown", "":
		return model.CompletenessUnknown, nil
	default:
		return "", fmt.Errorf("%w: unknown completeness %q", ErrSchema, *raw)
	}
}

type normalizedCompleteness model.SemanticCompleteness

func (c *normalizedCompleteness) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*c = normalizedCompleteness(model.CompletenessUnknown)
		return nil
	}
	var raw string
	if err := codec.UnmarshalStrict(trimmed, &raw); err != nil {
		return err
	}
	norm, err := NormalizeCompleteness(&raw)
	if err != nil {
		return err
	}
	*c = normalizedCompleteness(norm)
	return nil
}

// 5. NormalizeOutcomeScore parses numeric or percentage-string scores, scales
// fractional values in (0.0, 1.0) by 100 (e.g. 0.85 -> 85), rounds, and clamps to [0, 100].
func NormalizeOutcomeScore(raw []byte) (*uint8, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var v float64
	switch trimmed[0] {
	case '"':
		var s string
		if err := codec.UnmarshalStrict(trimmed, &s); err != nil {
			return nil, err
		}
		clean := strings.TrimSuffix(strings.TrimSpace(s), "%")
		parsed, err := strconv.ParseFloat(strings.TrimSpace(clean), 64)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid outcome_score string %q", ErrSchema, s)
		}
		v = parsed
	default:
		// Must be a JSON number (reject bools, arrays, objects).
		if trimmed[0] != '-' && (trimmed[0] < '0' || trimmed[0] > '9') {
			return nil, fmt.Errorf("%w: expected number or string for outcome_score", ErrSchema)
		}
		var num json.Number
		if err := codec.UnmarshalStrict(trimmed, &num); err != nil {
			return nil, err
		}
		parsed, err := strconv.ParseFloat(string(num), 64)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid outcome_score number", ErrSchema)
		}
		v = parsed
	}
	var clamped uint8
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0.0 {
		clamped = 0
	} else {
		// Fractional values in (0.0, 1.0) represent a 0..1 ratio (e.g. 0.85 -> 85);
		// integer 1 stays 1 on the 0..100 scale, matching Rust provider.rs:1061.
		if v <= 1.0 && v != math.Trunc(v) {
			v *= 100.0
		}
		rounded := math.Round(v)
		if rounded <= 0 {
			clamped = 0
		} else if rounded >= 100 {
			clamped = 100
		} else {
			clamped = uint8(rounded)
		}
	}
	return &clamped, nil
}

type normalizedOutcomeScore struct {
	value *uint8
}

func (s *normalizedOutcomeScore) UnmarshalJSON(data []byte) error {
	v, err := NormalizeOutcomeScore(data)
	if err != nil {
		return err
	}
	s.value = v
	return nil
}

type defaultOnNullBool bool

func (b *defaultOnNullBool) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*b = false
		return nil
	}
	var v bool
	if err := codec.UnmarshalStrict(trimmed, &v); err != nil {
		return err
	}
	*b = defaultOnNullBool(v)
	return nil
}

type defaultOnNullSlice[T any] []T

func (s *defaultOnNullSlice[T]) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*s = make([]T, 0)
		return nil
	}
	var items []T
	if err := codec.UnmarshalStrict(trimmed, &items); err != nil {
		return err
	}
	if items == nil {
		items = make([]T, 0)
	}
	*s = defaultOnNullSlice[T](items)
	return nil
}

// 6. Constraint IR Pre-Unwrapping + Per-Item Lenient Array Parsing
// + Strict Root DisallowUnknownFields

var (
	defaultConstraintTrueJSON  = []byte(`{"op":"eq","field":"revision_active","value":{"kind":"boolean","value":true}}`)
	defaultConstraintFalseJSON = []byte(`{"op":"eq","field":"revision_active","value":{"kind":"boolean","value":false}}`)
)

func defaultConstraintJSON(activeMatch bool) []byte {
	if activeMatch {
		return defaultConstraintTrueJSON
	}
	return defaultConstraintFalseJSON
}

// UnwrapProcedureJSONConstraints normalizes applicability_expr (default true),
// avoid_expr (false), completion_expr (false), and actions.branches[].condition (true)
// inside a raw JSON procedure object: unwraps {"kind":"constraint","expr":X} to X
// and replaces missing/null/{"kind":"always"} with Eq(revision_active, activeMatch).
func UnwrapProcedureJSONConstraints(raw []byte) ([]byte, error) {
	if firstNonSpace(raw) != '{' {
		return raw, nil
	}
	entries, err := decodeStrictObjectEntries(raw)
	if err != nil {
		return nil, err
	}
	fields := []struct {
		name        string
		activeMatch bool
	}{
		{"applicability_expr", true},
		{"avoid_expr", false},
		{"completion_expr", false},
	}
	for _, f := range fields {
		idx := findEntry(entries, f.name)
		if idx < 0 {
			entries = append(entries, objEntry{key: f.name, val: defaultConstraintJSON(f.activeMatch)})
		} else {
			unwrapped, err := unwrapOrDefaultConstraintExpr(entries[idx].val, f.activeMatch)
			if err != nil {
				return nil, err
			}
			entries[idx].val = unwrapped
		}
	}
	if actIdx := findEntry(entries, "actions"); actIdx >= 0 && firstNonSpace(entries[actIdx].val) == '{' {
		actEntries, err := decodeStrictObjectEntries(entries[actIdx].val)
		if err != nil {
			return nil, err
		}
		if brIdx := findEntry(actEntries, "branches"); brIdx >= 0 && firstNonSpace(actEntries[brIdx].val) == '[' {
			brItems, err := decodeArrayElements(actEntries[brIdx].val)
			if err != nil {
				return nil, err
			}
			for i, brRaw := range brItems {
				if firstNonSpace(brRaw) != '{' {
					continue
				}
				bEntries, err := decodeStrictObjectEntries(brRaw)
				if err != nil {
					return nil, err
				}
				if cIdx := findEntry(bEntries, "condition"); cIdx < 0 {
					bEntries = append(bEntries, objEntry{key: "condition", val: defaultConstraintJSON(true)})
				} else {
					unwrapped, err := unwrapOrDefaultConstraintExpr(bEntries[cIdx].val, true)
					if err != nil {
						return nil, err
					}
					bEntries[cIdx].val = unwrapped
				}
				brItems[i] = encodeObjectEntries(bEntries)
			}
			actEntries[brIdx].val = encodeArrayElements(brItems)
			entries[actIdx].val = encodeObjectEntries(actEntries)
		}
	}
	return encodeObjectEntries(entries), nil
}

func unwrapOrDefaultConstraintExpr(raw []byte, activeMatch bool) ([]byte, error) {
	cur := bytes.TrimSpace(raw)
	if len(cur) > 0 && cur[0] == '{' {
		entries, err := decodeStrictObjectEntries(cur)
		if err != nil {
			return nil, err
		}
		kindIdx := findEntry(entries, "kind")
		if kindIdx >= 0 {
			var kindStr string
			if codec.UnmarshalStrict(entries[kindIdx].val, &kindStr) == nil {
				if kindStr == "constraint" {
					if exprIdx := findEntry(entries, "expr"); exprIdx >= 0 {
						cur = bytes.TrimSpace(entries[exprIdx].val)
					}
				}
			}
		}
	}
	if len(cur) == 0 || bytes.Equal(cur, []byte("null")) {
		return defaultConstraintJSON(activeMatch), nil
	}
	if cur[0] == '{' {
		entries, err := decodeStrictObjectEntries(cur)
		if err != nil {
			return nil, err
		}
		if kindIdx := findEntry(entries, "kind"); kindIdx >= 0 {
			var kindStr string
			if codec.UnmarshalStrict(entries[kindIdx].val, &kindStr) == nil && kindStr == "always" {
				return defaultConstraintJSON(activeMatch), nil
			}
		}
	}
	return cur, nil
}

// --- Public Output Parsers ---

// ParseEpisodeSummaryOutput parses Stage 2b single-hop episode summary output:
// unwraps code fences and optional {"response":{...}}, strips "atoms" for
// lenient item-by-item decoding (truncated to <= 2), and enforces strict
// DisallowUnknownFields on the root summary object.
func ParseEpisodeSummaryOutput(content string) (ProviderEpisodeSummary, error) {
	rootBytes, err := UnwrapJSONRoot(content)
	if err != nil {
		return ProviderEpisodeSummary{}, ErrSchema
	}
	if firstNonSpace(rootBytes) != '{' {
		return ProviderEpisodeSummary{}, ErrSchema
	}
	entries, err := decodeStrictObjectEntries(rootBytes)
	if err != nil {
		return ProviderEpisodeSummary{}, ErrSchema
	}

	var atomsRaw []byte
	filtered := make([]objEntry, 0, len(entries))
	for _, e := range entries {
		if e.key == "atoms" {
			atomsRaw = e.val
		} else {
			filtered = append(filtered, e)
		}
	}

	var atoms []ProviderExtractedAtom
	if len(atomsRaw) == 0 {
		atoms = []ProviderExtractedAtom{}
	} else {
		atoms, err = parseLenientArrayItems[ProviderExtractedAtom](atomsRaw, "episode_summary_atom", "")
		if err != nil {
			return ProviderEpisodeSummary{}, err
		}
		if len(atoms) > 2 {
			atoms = atoms[:2]
		}
	}

	var summary ProviderEpisodeSummary
	if err := codec.UnmarshalStrict(encodeObjectEntries(filtered), &summary); err != nil {
		slog.Warn("provider episode_summary failed schema validation", "error", err, "content_len", len(content))
		return ProviderEpisodeSummary{}, ErrSchema
	}
	summary.Atoms = atoms
	return summary, nil
}

// ParseAssetExtractionOutput parses Stage 3a fallback atom extraction output
// (strict root key "atoms" only, lenient per-item drop, truncated to <= 2).
func ParseAssetExtractionOutput(content string) (AssetExtractionOutput, error) {
	atoms, err := parseLenientEnvelope[ProviderExtractedAtom](content, "asset_extraction", "atoms", "asset_extraction_atom", "")
	if err != nil {
		return AssetExtractionOutput{}, err
	}
	if len(atoms) > 2 {
		atoms = atoms[:2]
	}
	return AssetExtractionOutput{Atoms: atoms}, nil
}

// ParseAssetReconcileOutput parses Stage 3b reconcile output strictly
// (NOT item-lenient: an invalid op fails the whole response with ErrSchema).
func ParseAssetReconcileOutput(content string) (AssetReconcileOutput, error) {
	rootBytes, err := UnwrapJSONRoot(content)
	if err != nil {
		return AssetReconcileOutput{}, ErrSchema
	}
	var out AssetReconcileOutput
	if err := codec.UnmarshalStrict(rootBytes, &out); err != nil {
		slog.Warn("provider asset_reconcile failed schema validation", "error", err, "content_len", len(content))
		return AssetReconcileOutput{}, ErrSchema
	}
	return out, nil
}

// ParseProcedureDistillationOutput parses Stage 4 procedure distillation output
// (strict root key "ops" only, unwraps Constraint IR on each op's "procedure",
// lenient per-item drop, truncated to <= 3).
func ParseProcedureDistillationOutput(content string) (ProcedureDistillationOutput, error) {
	ops, err := parseLenientEnvelope[ProcedureDistillationOp](
		content,
		"procedure_distillation",
		"ops",
		"procedure_distillation_op",
		"procedure",
	)
	if err != nil {
		return ProcedureDistillationOutput{}, err
	}
	if len(ops) > 3 {
		ops = ops[:3]
	}
	return ProcedureDistillationOutput{Ops: ops}, nil
}

// ParseDeepDreamCleanupOutput parses AutoDream Stage 1 cleanup output
// (strict root key "decisions" only, unwraps Constraint IR on "refined_procedure",
// lenient per-item drop).
func ParseDeepDreamCleanupOutput(content string) (DeepDreamCleanupOutput, error) {
	decisions, err := parseLenientEnvelope[DeepDreamCleanupDecision](
		content,
		"deep_dream_cleanup",
		"decisions",
		"deep_dream_cleanup_decision",
		"refined_procedure",
	)
	if err != nil {
		return DeepDreamCleanupOutput{}, err
	}
	return DeepDreamCleanupOutput{Decisions: decisions}, nil
}

// ParseDeepDreamActiveInspectOutput parses AutoDream Stage 2 active inspection output
// (strict root key "ops" only, unwraps Constraint IR on "refined_procedure",
// lenient per-item drop, truncated to <= 4).
func ParseDeepDreamActiveInspectOutput(content string) (DeepDreamActiveInspectOutput, error) {
	ops, err := parseLenientEnvelope[DeepDreamActiveOp](
		content,
		"deep_dream_active_inspect",
		"ops",
		"deep_dream_active_op",
		"refined_procedure",
	)
	if err != nil {
		return DeepDreamActiveInspectOutput{}, err
	}
	if len(ops) > 4 {
		ops = ops[:4]
	}
	return DeepDreamActiveInspectOutput{Ops: ops}, nil
}

// ParseToolPreCompressOutput parses Stage 2a tool pre-compression output and
// verifies exact cardinality and index ordering against expected items.
func ParseToolPreCompressOutput(content string, expected []ToolPreCompressItem) ([]CompressedToolItem, error) {
	rootBytes, err := UnwrapJSONRoot(content)
	if err != nil {
		return nil, ErrSchema
	}
	var resp toolPreCompressResponse
	if err := codec.UnmarshalStrict(rootBytes, &resp); err != nil {
		slog.Warn("provider tool_pre_compress failed schema validation", "error", err)
		return nil, ErrSchema
	}
	if resp.CompressedItems == nil || len(*resp.CompressedItems) != len(expected) {
		return nil, ErrSchema
	}
	items := *resp.CompressedItems
	for i := range expected {
		if items[i].Idx != expected[i].Idx {
			return nil, ErrSchema
		}
	}
	return items, nil
}

// ParseSessionBoundaryOutput parses Stage 1 boundary detection output, safely
// stripping Markdown fences and optional {"response":{...}} wrapper while
// enforcing strict unknown-field rejection and decision invariants.
func ParseSessionBoundaryOutput(content string, msgCount uint32, isFinal bool) (SessionBoundaryDecision, error) {
	rootBytes, err := UnwrapJSONRoot(content)
	if err != nil {
		return SessionBoundaryDecision{}, ErrSchema
	}
	var decision SessionBoundaryDecision
	if err := codec.UnmarshalStrict(rootBytes, &decision); err != nil {
		return SessionBoundaryDecision{}, ErrSchema
	}
	if err := decision.Validate(msgCount, isFinal); err != nil {
		return SessionBoundaryDecision{}, err
	}
	return decision, nil
}

// ParseDeepSearchOutput parses Deep Search Round-2 sufficiency/rewrite output,
// safely stripping Markdown fences while rejecting unknown fields and invalid queries.
func ParseDeepSearchOutput(content string) (DeepSearchRewriteDecision, error) {
	stripped := []byte(StripJSONCodeFence(content))
	var decision DeepSearchRewriteDecision
	if err := codec.UnmarshalStrict(stripped, &decision); err != nil {
		return DeepSearchRewriteDecision{}, ErrSchema
	}
	if err := decision.Validate(); err != nil {
		return DeepSearchRewriteDecision{}, err
	}
	return decision, nil
}

// --- Lenient Envelope & Array Helpers ---

func parseLenientEnvelope[T any](
	content string,
	rootLabel string,
	key string,
	itemLabel string,
	procField string,
) ([]T, error) {
	rootBytes, err := UnwrapJSONRoot(content)
	if err != nil {
		slog.Warn("provider output failed JSON parsing", "kind", rootLabel, "error", err, "content_len", len(content))
		return nil, ErrSchema
	}
	if firstNonSpace(rootBytes) != '{' {
		return nil, ErrSchema
	}
	entries, err := decodeStrictObjectEntries(rootBytes)
	if err != nil {
		return nil, ErrSchema
	}
	var arrRaw []byte
	for _, e := range entries {
		if e.key != key {
			return nil, ErrSchema
		}
		arrRaw = e.val
	}
	if len(arrRaw) == 0 {
		return []T{}, nil
	}
	return parseLenientArrayItems[T](arrRaw, itemLabel, procField)
}

func parseLenientArrayItems[T any](raw []byte, itemLabel, procField string) ([]T, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return []T{}, nil
	}
	var rawItems [][]byte
	switch trimmed[0] {
	case '[':
		elems, err := decodeArrayElements(trimmed)
		if err != nil {
			return nil, ErrSchema
		}
		rawItems = elems
	case '{':
		entries, err := decodeStrictObjectEntries(trimmed)
		if err != nil {
			return nil, ErrSchema
		}
		if len(entries) == 0 {
			return []T{}, nil
		}
		rawItems = [][]byte{trimmed}
	default:
		return nil, ErrSchema
	}

	out := make([]T, 0, len(rawItems))
	for _, itemRaw := range rawItems {
		candidate := itemRaw
		if procField != "" && firstNonSpace(candidate) == '{' {
			rewritten, err := rewriteItemProcedureField(candidate, procField)
			if err != nil {
				slog.Warn("dropped malformed provider array item", "kind", itemLabel, "error", err)
				continue
			}
			candidate = rewritten
		}
		var parsed T
		if err := codec.UnmarshalStrict(candidate, &parsed); err != nil {
			slog.Warn("dropped malformed provider array item", "kind", itemLabel, "error", err)
			continue
		}
		out = append(out, parsed)
	}
	return out, nil
}

func rewriteItemProcedureField(itemRaw []byte, procField string) ([]byte, error) {
	entries, err := decodeStrictObjectEntries(itemRaw)
	if err != nil {
		return nil, err
	}
	idx := findEntry(entries, procField)
	if idx < 0 || firstNonSpace(entries[idx].val) != '{' {
		return itemRaw, nil
	}
	unwrapped, err := UnwrapProcedureJSONConstraints(entries[idx].val)
	if err != nil {
		return nil, err
	}
	entries[idx].val = unwrapped
	return encodeObjectEntries(entries), nil
}

// --- Strict Low-Level jsontext Helpers (No Duplicate Keys, Valid UTF-8, Single Value) ---

type objEntry struct {
	key string
	val []byte
}

func validateStrictJSON(data []byte) error {
	dec := jsontext.NewDecoder(
		bytes.NewReader(data),
		jsontext.AllowDuplicateNames(false),
		jsontext.AllowInvalidUTF8(false),
	)
	if _, err := dec.ReadValue(); err != nil {
		return err
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return codec.ErrTrailingData
	}
	return nil
}

func decodeStrictObjectEntries(data []byte) ([]objEntry, error) {
	dec := jsontext.NewDecoder(
		bytes.NewReader(data),
		jsontext.AllowDuplicateNames(false),
		jsontext.AllowInvalidUTF8(false),
	)
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, err
	}
	if tok.Kind() != '{' {
		return nil, ErrSchema
	}
	var entries []objEntry
	for dec.PeekKind() != '}' {
		kTok, err := dec.ReadToken()
		if err != nil {
			return nil, err
		}
		key := kTok.String()
		vRaw, err := dec.ReadValue()
		if err != nil {
			return nil, err
		}
		entries = append(entries, objEntry{
			key: key,
			val: append([]byte(nil), vRaw...),
		})
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, err
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, codec.ErrTrailingData
	}
	return entries, nil
}

func decodeArrayElements(data []byte) ([][]byte, error) {
	dec := jsontext.NewDecoder(
		bytes.NewReader(data),
		jsontext.AllowDuplicateNames(false),
		jsontext.AllowInvalidUTF8(false),
	)
	tok, err := dec.ReadToken()
	if err != nil {
		return nil, err
	}
	if tok.Kind() != '[' {
		return nil, ErrSchema
	}
	var elems [][]byte
	for dec.PeekKind() != ']' {
		vRaw, err := dec.ReadValue()
		if err != nil {
			return nil, err
		}
		elems = append(elems, append([]byte(nil), vRaw...))
	}
	if _, err := dec.ReadToken(); err != nil {
		return nil, err
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, codec.ErrTrailingData
	}
	return elems, nil
}

func findEntry(entries []objEntry, key string) int {
	for i := range entries {
		if entries[i].key == key {
			return i
		}
	}
	return -1
}

func encodeObjectEntries(entries []objEntry) []byte {
	var buf bytes.Buffer
	enc := jsontext.NewEncoder(&buf, jsontext.EscapeForHTML(false), jsontext.EscapeForJS(false))
	_ = enc.WriteToken(jsontext.BeginObject)
	for _, e := range entries {
		_ = enc.WriteToken(jsontext.String(e.key))
		_ = enc.WriteValue(e.val)
	}
	_ = enc.WriteToken(jsontext.EndObject)
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
}

func encodeArrayElements(elems [][]byte) []byte {
	var buf bytes.Buffer
	enc := jsontext.NewEncoder(&buf, jsontext.EscapeForHTML(false), jsontext.EscapeForJS(false))
	_ = enc.WriteToken(jsontext.BeginArray)
	for _, el := range elems {
		_ = enc.WriteValue(el)
	}
	_ = enc.WriteToken(jsontext.EndArray)
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
}

func firstNonSpace(b []byte) byte {
	for _, c := range b {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		default:
			return c
		}
	}
	return 0
}
