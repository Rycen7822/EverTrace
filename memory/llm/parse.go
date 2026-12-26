package llm

import (
	"bytes"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"evertrace/core/codec"
	"evertrace/core/model"
)

var wireUnmarshalOpts = jsonv2.JoinOptions(
	jsonv1.DefaultOptionsV1(),
	jsonv2.RejectUnknownMembers(false),
	jsonv2.MatchCaseInsensitiveNames(false),
	jsonv1.MatchCaseSensitiveDelimiter(false),
	jsonv1.ReportErrorsWithLegacySemantics(false),
	jsontext.AllowDuplicateNames(false),
	jsontext.AllowInvalidUTF8(false),
)

var wireSyntaxOpts = jsonv2.JoinOptions(
	jsontext.AllowDuplicateNames(false),
	jsontext.AllowInvalidUTF8(false),
)

func unmarshalWireStrict(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return ErrSchema
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return ErrSchema
	}
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed), wireSyntaxOpts)
	if err := jsonv2.UnmarshalDecode(dec, dst, wireUnmarshalOpts); err != nil {
		return ErrSchema
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return ErrSchema
	}
	return nil
}

func unmarshalWireArray[T any](data []byte) ([]T, error) {
	if !utf8.Valid(data) {
		return nil, ErrSchema
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, ErrSchema
	}
	dec := jsontext.NewDecoder(bytes.NewReader(trimmed), wireSyntaxOpts)
	var items []T
	if err := jsonv2.UnmarshalDecode(dec, &items, wireUnmarshalOpts); err != nil {
		return nil, ErrSchema
	}
	if _, err := dec.ReadToken(); !errors.Is(err, io.EOF) {
		return nil, ErrSchema
	}
	return items, nil
}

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

// UnwrapJSONRoot unwraps single-key {"response":{...}} envelopes emitted by some LLMs,
// leaving multi-key objects intact so strict decoding rejects injected sibling fields.
func UnwrapJSONRoot(content string) ([]byte, error) {
	stripped := []byte(StripJSONCodeFence(content))
	var root jsontext.Value
	if err := codec.UnmarshalStrict(stripped, &root); err != nil {
		return nil, ErrSchema
	}
	if root.Kind() != '{' {
		return stripped, nil
	}
	var env struct {
		Response jsontext.Value `json:"response"`
	}
	if err := codec.UnmarshalStrict(stripped, &env); err == nil && len(env.Response) > 0 && env.Response.Kind() == '{' {
		return env.Response, nil
	}
	return stripped, nil
}

// FlexSlice decodes LLM array fields that arrive as null, {}, a single T, or []T.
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
		var empty struct{}
		if err := codec.UnmarshalStrict(trimmed, &empty); err == nil {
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
		if trimmed[0] != '-' && (trimmed[0] < '0' || trimmed[0] > '9') {
			return nil, fmt.Errorf("%w: expected number or string for outcome_score", ErrSchema)
		}
		var num jsonv1.Number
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
		// LLMs sometimes emit 0..1 ratios (e.g. 0.85 -> 85); keep integer 1 on the 0..100 scale.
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

func decodeLenientConstraintExpr(raw jsontext.Value, activeMatch bool) (model.ConstraintExpr, error) {
	cur := bytes.TrimSpace(raw)
	if len(cur) == 0 || bytes.Equal(cur, []byte("null")) {
		return model.DefaultProcedureConstraintExpr(activeMatch), nil
	}
	if cur[0] == '{' {
		var wrapper struct {
			Kind string         `json:"kind"`
			Expr jsontext.Value `json:"expr"`
		}
		if err := codec.UnmarshalStrict(cur, &wrapper); err == nil {
			switch wrapper.Kind {
			case "always":
				if len(wrapper.Expr) == 0 {
					return model.DefaultProcedureConstraintExpr(activeMatch), nil
				}
			case "constraint":
				cur = bytes.TrimSpace(wrapper.Expr)
				if len(cur) == 0 || bytes.Equal(cur, []byte("null")) {
					return model.DefaultProcedureConstraintExpr(activeMatch), nil
				}
				var innerAlways struct {
					Kind string `json:"kind"`
				}
				if err := codec.UnmarshalStrict(cur, &innerAlways); err == nil && innerAlways.Kind == "always" {
					return model.DefaultProcedureConstraintExpr(activeMatch), nil
				}
			}
		}
	}
	var expr model.ConstraintExpr
	if err := codec.UnmarshalStrict(cur, &expr); err != nil {
		return model.ConstraintExpr{}, err
	}
	return expr, nil
}

func ParseEpisodeSummaryOutput(content string) (EpisodeSummary, error) {
	rootBytes, err := UnwrapJSONRoot(content)
	if err != nil {
		return EpisodeSummary{}, ErrSchema
	}
	var raw rawEpisodeSummary
	if err := codec.UnmarshalStrict(rootBytes, &raw); err != nil {
		slog.Warn("provider episode_summary failed schema validation", "error", err, "content_len", len(content))
		return EpisodeSummary{}, ErrSchema
	}
	atoms, err := parseLenientArrayItems[ProviderExtractedAtom](raw.Atoms, "episode_summary_atom")
	if err != nil {
		return EpisodeSummary{}, err
	}
	if len(atoms) > 2 {
		atoms = atoms[:2]
	}
	return raw.toEpisodeSummary(atoms), nil
}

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

func ParseProcedureDistillationOutput(content string) (ProcedureDistillOutput, error) {
	ops, err := parseLenientOpsEnvelope[ProcedureDistillationOp](
		content,
		"procedure_distillation",
		"procedure_distillation_op",
	)
	if err != nil {
		return ProcedureDistillOutput{}, err
	}
	if len(ops) > 3 {
		ops = ops[:3]
	}
	return ProcedureDistillOutput{Ops: ops}, nil
}

func ParseDeepDreamCleanupOutput(content string) (DeepDreamCleanupOutput, error) {
	rootBytes, err := UnwrapJSONRoot(content)
	if err != nil {
		slog.Warn("provider output failed JSON parsing", "kind", "deep_dream_cleanup", "error", err, "content_len", len(content))
		return DeepDreamCleanupOutput{}, ErrSchema
	}
	var env struct {
		Decisions jsontext.Value `json:"decisions"`
	}
	if err := codec.UnmarshalStrict(rootBytes, &env); err != nil {
		return DeepDreamCleanupOutput{}, ErrSchema
	}
	decisions, err := parseLenientArrayItems[DeepDreamCleanupDecision](env.Decisions, "deep_dream_cleanup_decision")
	if err != nil {
		return DeepDreamCleanupOutput{}, err
	}
	return DeepDreamCleanupOutput{Decisions: decisions}, nil
}

func ParseDeepDreamActiveInspectOutput(content string) (DeepDreamActiveOutput, error) {
	ops, err := parseLenientOpsEnvelope[DeepDreamActiveOp](
		content,
		"deep_dream_active_inspect",
		"deep_dream_active_op",
	)
	if err != nil {
		return DeepDreamActiveOutput{}, err
	}
	if len(ops) > 4 {
		ops = ops[:4]
	}
	return DeepDreamActiveOutput{Ops: ops}, nil
}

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

func ParseSessionBoundaryOutput(content string, msgCount uint32, isFinal bool) (BoundaryDecision, error) {
	rootBytes, err := UnwrapJSONRoot(content)
	if err != nil {
		return BoundaryDecision{}, ErrSchema
	}
	var decision BoundaryDecision
	if err := codec.UnmarshalStrict(rootBytes, &decision); err != nil {
		return BoundaryDecision{}, ErrSchema
	}
	if err := decision.Validate(msgCount, isFinal); err != nil {
		return BoundaryDecision{}, err
	}
	return decision, nil
}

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

func parseLenientOpsEnvelope[T any](content, rootLabel, itemLabel string) ([]T, error) {
	rootBytes, err := UnwrapJSONRoot(content)
	if err != nil {
		slog.Warn("provider output failed JSON parsing", "kind", rootLabel, "error", err, "content_len", len(content))
		return nil, ErrSchema
	}
	var env struct {
		Ops jsontext.Value `json:"ops"`
	}
	if err := codec.UnmarshalStrict(rootBytes, &env); err != nil {
		return nil, ErrSchema
	}
	return parseLenientArrayItems[T](env.Ops, itemLabel)
}

func parseLenientArrayItems[T any](raw jsontext.Value, itemLabel string) ([]T, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return []T{}, nil
	}
	var rawItems []jsontext.Value
	switch trimmed[0] {
	case '[':
		if err := codec.UnmarshalStrict(trimmed, &rawItems); err != nil {
			return nil, ErrSchema
		}
	case '{':
		var empty struct{}
		if err := codec.UnmarshalStrict(trimmed, &empty); err == nil {
			return []T{}, nil
		}
		var obj jsontext.Value
		if err := codec.UnmarshalStrict(trimmed, &obj); err != nil {
			return nil, ErrSchema
		}
		rawItems = []jsontext.Value{trimmed}
	default:
		return nil, ErrSchema
	}

	out := make([]T, 0, len(rawItems))
	for _, itemRaw := range rawItems {
		var parsed T
		if err := codec.UnmarshalStrict(itemRaw, &parsed); err != nil {
			slog.Warn("dropped malformed provider array item", "kind", itemLabel, "error", err)
			continue
		}
		out = append(out, parsed)
	}
	return out, nil
}
