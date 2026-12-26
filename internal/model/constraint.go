package model

import (
	"fmt"
	"slices"
	"strings"

	"evertrace/internal/canonical"
	"evertrace/internal/codec"
)

const (
	MaxConstraintDepth      = 12
	MaxConstraintNodes      = 128
	MaxConstraintBoolTerms  = 32
	MaxConstraintInValues   = 64
	MaxConstraintValueBytes = 256
)

type ConstraintField string

const (
	FieldAgentKind          ConstraintField = "agent_kind"
	FieldTaskKind           ConstraintField = "task_kind"
	FieldProjectFamily      ConstraintField = "project_family"
	FieldToolchain          ConstraintField = "toolchain"
	FieldOperationKind      ConstraintField = "operation_kind"
	FieldPhaseKind          ConstraintField = "phase_kind"
	FieldArtifactKind       ConstraintField = "artifact_kind"
	FieldEnvironmentProfile ConstraintField = "environment_profile"
	FieldRevisionActive     ConstraintField = "revision_active"
	FieldVerifierState      ConstraintField = "verifier_state"
	FieldPhase              ConstraintField = "phase"
	FieldFailureSignature   ConstraintField = "failure_signature"
	FieldWorktreeLineage    ConstraintField = "worktree_lineage"
	FieldArtifactVersion    ConstraintField = "artifact_version"
	FieldExperimentState    ConstraintField = "experiment_state"
)

var constraintFieldOrder = [...]ConstraintField{
	FieldAgentKind,
	FieldTaskKind,
	FieldProjectFamily,
	FieldToolchain,
	FieldOperationKind,
	FieldPhaseKind,
	FieldArtifactKind,
	FieldEnvironmentProfile,
	FieldRevisionActive,
	FieldVerifierState,
	FieldPhase,
	FieldFailureSignature,
	FieldWorktreeLineage,
	FieldArtifactVersion,
	FieldExperimentState,
}

// ConstraintFieldOrder returns a fresh copy of all 15 ConstraintFields in
// canonical Rust declaration order (constraint.rs:14-31).
func ConstraintFieldOrder() []ConstraintField {
	out := make([]ConstraintField, len(constraintFieldOrder))
	copy(out, constraintFieldOrder[:])
	return out
}

// OrderIndex returns the 0-based canonical declaration index of f, or -1 if invalid.
func (f ConstraintField) OrderIndex() int {
	return f.order()
}

// fieldOrder matches Rust enum declaration order in constraint.rs:14-31.
func (f ConstraintField) order() int {
	switch f {
	case FieldAgentKind:
		return 0
	case FieldTaskKind:
		return 1
	case FieldProjectFamily:
		return 2
	case FieldToolchain:
		return 3
	case FieldOperationKind:
		return 4
	case FieldPhaseKind:
		return 5
	case FieldArtifactKind:
		return 6
	case FieldEnvironmentProfile:
		return 7
	case FieldRevisionActive:
		return 8
	case FieldVerifierState:
		return 9
	case FieldPhase:
		return 10
	case FieldFailureSignature:
		return 11
	case FieldWorktreeLineage:
		return 12
	case FieldArtifactVersion:
		return 13
	case FieldExperimentState:
		return 14
	default:
		return -1
	}
}

func (f ConstraintField) Valid() bool { return f.order() >= 0 }

func (f *ConstraintField) UnmarshalText(b []byte) error {
	v := ConstraintField(b)
	if !v.Valid() {
		return NewError(ErrorInvalidInput, "unknown constraint field")
	}
	*f = v
	return nil
}

func (f ConstraintField) SupportsTransition() bool {
	switch f {
	case FieldPhaseKind, FieldRevisionActive, FieldVerifierState,
		FieldPhase, FieldWorktreeLineage, FieldArtifactVersion, FieldExperimentState:
		return true
	default:
		return false
	}
}

func (f ConstraintField) Accepts(v ConstraintValue) bool {
	if !f.Valid() {
		return false
	}
	if f == FieldRevisionActive {
		return v.Kind == ConstraintValueBoolean
	}
	return v.Kind == ConstraintValueText
}

type ConstraintValueKind string

const (
	ConstraintValueText    ConstraintValueKind = "text"
	ConstraintValueBoolean ConstraintValueKind = "boolean"
)

// ConstraintValue is adjacently tagged (`{"kind":"text","value":"..."}` / `{"kind":"boolean","value":true}`).
type ConstraintValue struct {
	Kind    ConstraintValueKind
	Text    string
	Boolean bool
}

func TextValue(s string) ConstraintValue { return ConstraintValue{Kind: ConstraintValueText, Text: s} }
func BoolValue(b bool) ConstraintValue {
	return ConstraintValue{Kind: ConstraintValueBoolean, Boolean: b}
}

func (v ConstraintValue) Validate() error {
	switch v.Kind {
	case ConstraintValueText:
		if len(v.Text) == 0 || len(v.Text) > MaxConstraintValueBytes || hasControlChars(v.Text) {
			return NewError(ErrorInvalidInput, "invalid constraint text value")
		}
		return nil
	case ConstraintValueBoolean:
		return nil
	default:
		return NewError(ErrorInvalidInput, "invalid constraint value kind")
	}
}

// Compare matches Rust Ord on ConstraintValue (Text < Boolean; then lexicographical / false < true).
func (v ConstraintValue) Compare(other ConstraintValue) int {
	if v.Kind != other.Kind {
		if v.Kind == ConstraintValueText {
			return -1
		}
		return 1
	}
	if v.Kind == ConstraintValueText {
		return strings.Compare(v.Text, other.Text)
	}
	if v.Boolean == other.Boolean {
		return 0
	}
	if !v.Boolean && other.Boolean {
		return -1
	}
	return 1
}

func (v ConstraintValue) CanonicalValue() canonical.Value {
	if v.Kind == ConstraintValueBoolean {
		return canonical.Bool(v.Boolean)
	}
	return canonical.String(v.Text)
}

func (v ConstraintValue) MarshalJSON() ([]byte, error) {
	if err := v.Validate(); err != nil {
		return nil, err
	}
	if v.Kind == ConstraintValueBoolean {
		return codec.MarshalAdjacent("kind", "boolean", "value", v.Boolean, true)
	}
	return codec.MarshalAdjacent("kind", "text", "value", v.Text, true)
}

func (v *ConstraintValue) UnmarshalJSON(data []byte) error {
	tag, content, hasContent, err := codec.UnmarshalAdjacent(data, "kind", "value")
	if err != nil {
		return err
	}
	if !hasContent {
		return NewError(ErrorInvalidInput, "constraint value requires content")
	}
	switch ConstraintValueKind(tag) {
	case ConstraintValueText:
		var s string
		if err := codec.UnmarshalStrict(content, &s); err != nil {
			return err
		}
		*v = TextValue(s)
		return nil
	case ConstraintValueBoolean:
		var b bool
		if err := codec.UnmarshalStrict(content, &b); err != nil {
			return err
		}
		*v = BoolValue(b)
		return nil
	default:
		return fmt.Errorf("%w: kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

type ConstraintBinding struct {
	Field ConstraintField `json:"field"`
	Value ConstraintValue `json:"value"`
}

type ConstraintState struct {
	Bindings []ConstraintBinding `json:"bindings"`
}

func (s ConstraintState) Validate() error {
	if len(s.Bindings) > MaxConstraintNodes {
		return NewError(ErrorInvalidInput, "too many constraint state bindings")
	}
	for i, b := range s.Bindings {
		if !b.Field.Valid() {
			return NewError(ErrorInvalidInput, "invalid constraint binding field")
		}
		if i > 0 && s.Bindings[i-1].Field.order() >= b.Field.order() {
			return NewError(ErrorInvalidInput, "constraint state bindings must be strictly sorted by field")
		}
		if err := b.Value.Validate(); err != nil {
			return err
		}
		if !b.Field.Accepts(b.Value) {
			return NewError(ErrorInvalidInput, "constraint binding value type mismatch")
		}
	}
	return nil
}

func (s ConstraintState) values() (map[ConstraintField]ConstraintValue, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	out := make(map[ConstraintField]ConstraintValue, len(s.Bindings))
	for _, b := range s.Bindings {
		out[b.Field] = b.Value
	}
	return out, nil
}

// ConstraintTruth implements Kleene 3-valued logic; only TruthTrue allows enforcement.
type ConstraintTruth string

const (
	TruthTrue    ConstraintTruth = "true"
	TruthFalse   ConstraintTruth = "false"
	TruthUnknown ConstraintTruth = "unknown"
)

func TruthFromBool(b bool) ConstraintTruth {
	if b {
		return TruthTrue
	}
	return TruthFalse
}

func (t ConstraintTruth) AllowsEnforcement() bool { return t == TruthTrue }

func (t ConstraintTruth) And(other ConstraintTruth) ConstraintTruth {
	if t == TruthFalse || other == TruthFalse {
		return TruthFalse
	}
	if t == TruthTrue && other == TruthTrue {
		return TruthTrue
	}
	return TruthUnknown
}

func (t ConstraintTruth) Or(other ConstraintTruth) ConstraintTruth {
	if t == TruthTrue || other == TruthTrue {
		return TruthTrue
	}
	if t == TruthFalse && other == TruthFalse {
		return TruthFalse
	}
	return TruthUnknown
}

func (t ConstraintTruth) Not() ConstraintTruth {
	switch t {
	case TruthTrue:
		return TruthFalse
	case TruthFalse:
		return TruthTrue
	default:
		return TruthUnknown
	}
}

type ConstraintOp string

const (
	OpAll          ConstraintOp = "all"
	OpAny          ConstraintOp = "any"
	OpNot          ConstraintOp = "not"
	OpEq           ConstraintOp = "eq"
	OpIn           ConstraintOp = "in"
	OpExists       ConstraintOp = "exists"
	OpChanged      ConstraintOp = "changed"
	OpTransitioned ConstraintOp = "transitioned"
)

// ConstraintExpr is internally tagged by "op" and evaluated under Kleene 3-valued logic.
type ConstraintExpr struct {
	Op     ConstraintOp
	Terms  []ConstraintExpr  // all, any
	Term   *ConstraintExpr   // not
	Field  ConstraintField   // eq, in, exists, changed, transitioned
	Value  ConstraintValue   // eq
	Values []ConstraintValue // in
	From   ConstraintValue   // transitioned
	To     ConstraintValue   // transitioned
}

func ConstraintAll(terms ...ConstraintExpr) ConstraintExpr {
	return ConstraintExpr{Op: OpAll, Terms: terms}
}
func ConstraintAny(terms ...ConstraintExpr) ConstraintExpr {
	return ConstraintExpr{Op: OpAny, Terms: terms}
}
func ConstraintNot(term ConstraintExpr) ConstraintExpr { return ConstraintExpr{Op: OpNot, Term: &term} }
func ConstraintEq(field ConstraintField, value ConstraintValue) ConstraintExpr {
	return ConstraintExpr{Op: OpEq, Field: field, Value: value}
}
func ConstraintIn(field ConstraintField, values ...ConstraintValue) ConstraintExpr {
	return ConstraintExpr{Op: OpIn, Field: field, Values: values}
}
func ConstraintExists(field ConstraintField) ConstraintExpr {
	return ConstraintExpr{Op: OpExists, Field: field}
}
func ConstraintChanged(field ConstraintField) ConstraintExpr {
	return ConstraintExpr{Op: OpChanged, Field: field}
}
func ConstraintTransitioned(field ConstraintField, from, to ConstraintValue) ConstraintExpr {
	return ConstraintExpr{Op: OpTransitioned, Field: field, From: from, To: to}
}

func (e ConstraintExpr) Equal(other ConstraintExpr) bool {
	if e.Op != other.Op || e.Field != other.Field || e.Value != other.Value || e.From != other.From || e.To != other.To {
		return false
	}
	if len(e.Terms) != len(other.Terms) || len(e.Values) != len(other.Values) {
		return false
	}
	for i := range e.Terms {
		if !e.Terms[i].Equal(other.Terms[i]) {
			return false
		}
	}
	for i := range e.Values {
		if e.Values[i] != other.Values[i] {
			return false
		}
	}
	if (e.Term == nil) != (other.Term == nil) {
		return false
	}
	if e.Term != nil && !e.Term.Equal(*other.Term) {
		return false
	}
	return true
}

// Clone returns a deep copy of e with no aliased nested terms or value slices.
func (e ConstraintExpr) Clone() ConstraintExpr {
	out := e
	if e.Terms != nil {
		out.Terms = make([]ConstraintExpr, len(e.Terms))
		for i := range e.Terms {
			out.Terms[i] = e.Terms[i].Clone()
		}
	}
	if e.Term != nil {
		t := e.Term.Clone()
		out.Term = &t
	}
	if e.Values != nil {
		out.Values = slices.Clone(e.Values)
	}
	return out
}

// ReferencedFields returns the deduplicated, lexicographically sorted valid
// ConstraintFields referenced recursively by e.
func (e ConstraintExpr) ReferencedFields() []ConstraintField {
	set := make(map[ConstraintField]struct{})
	e.collectReferencedFields(set)
	if len(set) == 0 {
		return nil
	}
	out := make([]ConstraintField, 0, len(set))
	for f := range set {
		out = append(out, f)
	}
	slices.Sort(out)
	return out
}

func (e ConstraintExpr) collectReferencedFields(out map[ConstraintField]struct{}) {
	switch e.Op {
	case OpAll, OpAny:
		for _, term := range e.Terms {
			term.collectReferencedFields(out)
		}
	case OpNot:
		if e.Term != nil {
			e.Term.collectReferencedFields(out)
		}
	case OpEq, OpIn, OpExists, OpChanged, OpTransitioned:
		if e.Field.Valid() {
			out[e.Field] = struct{}{}
		}
	}
}

func (e ConstraintExpr) Validate() error {
	nodes := 0
	return e.validateInner(1, &nodes)
}

func (e ConstraintExpr) validateInner(depth int, nodes *int) error {
	*nodes++
	if depth > MaxConstraintDepth || *nodes > MaxConstraintNodes {
		return NewError(ErrorInvalidInput, "constraint expression exceeds depth or node budget")
	}
	switch e.Op {
	case OpAll, OpAny:
		if len(e.Terms) == 0 || len(e.Terms) > MaxConstraintBoolTerms {
			return NewError(ErrorInvalidInput, "boolean constraint requires 1..=32 terms")
		}
		for _, term := range e.Terms {
			if err := term.validateInner(depth+1, nodes); err != nil {
				return err
			}
		}
	case OpNot:
		if e.Term == nil {
			return NewError(ErrorInvalidInput, "not constraint requires term")
		}
		return e.Term.validateInner(depth+1, nodes)
	case OpEq:
		if err := e.Value.Validate(); err != nil {
			return err
		}
		if !e.Field.Accepts(e.Value) {
			return NewError(ErrorInvalidInput, "eq field/value mismatch")
		}
	case OpIn:
		if len(e.Values) == 0 || len(e.Values) > MaxConstraintInValues {
			return NewError(ErrorInvalidInput, "in constraint requires 1..=64 values")
		}
		for i, v := range e.Values {
			if err := v.Validate(); err != nil {
				return err
			}
			if !e.Field.Accepts(v) {
				return NewError(ErrorInvalidInput, "in field/value mismatch")
			}
			if i > 0 && e.Values[i-1].Compare(v) >= 0 {
				return NewError(ErrorInvalidInput, "in values must be strictly sorted unique")
			}
		}
	case OpExists, OpChanged:
		if !e.Field.Valid() {
			return NewError(ErrorInvalidInput, "invalid constraint field")
		}
	case OpTransitioned:
		if err := e.From.Validate(); err != nil {
			return err
		}
		if err := e.To.Validate(); err != nil {
			return err
		}
		if !e.Field.SupportsTransition() || !e.Field.Accepts(e.From) || !e.Field.Accepts(e.To) || e.From == e.To {
			return NewError(ErrorInvalidInput, "invalid transitioned constraint")
		}
	default:
		return NewError(ErrorInvalidInput, "unknown constraint op")
	}
	return nil
}

// Evaluate runs Kleene 3-valued evaluation; missing fields ALWAYS yield TruthUnknown
// (including Exists(missing) == TruthUnknown!).
func (e ConstraintExpr) Evaluate(current ConstraintState, previous *ConstraintState) ConstraintTruth {
	if e.Validate() != nil {
		return TruthUnknown
	}
	curVals, err := current.values()
	if err != nil {
		return TruthUnknown
	}
	var prevVals map[ConstraintField]ConstraintValue
	if previous != nil {
		prevVals, err = previous.values()
		if err != nil {
			return TruthUnknown
		}
	}
	return e.evaluateInner(curVals, prevVals)
}

func (e ConstraintExpr) evaluateInner(current, previous map[ConstraintField]ConstraintValue) ConstraintTruth {
	switch e.Op {
	case OpAll:
		acc := TruthTrue
		for _, term := range e.Terms {
			acc = acc.And(term.evaluateInner(current, previous))
		}
		return acc
	case OpAny:
		acc := TruthFalse
		for _, term := range e.Terms {
			acc = acc.Or(term.evaluateInner(current, previous))
		}
		return acc
	case OpNot:
		return e.Term.evaluateInner(current, previous).Not()
	case OpEq:
		observed, ok := current[e.Field]
		if !ok {
			return TruthUnknown
		}
		return TruthFromBool(observed == e.Value)
	case OpIn:
		observed, ok := current[e.Field]
		if !ok {
			return TruthUnknown
		}
		return TruthFromBool(slices.Contains(e.Values, observed))
	case OpExists:
		if _, ok := current[e.Field]; ok {
			return TruthTrue
		}
		return TruthUnknown
	case OpChanged:
		if previous == nil {
			return TruthUnknown
		}
		before, okB := previous[e.Field]
		after, okA := current[e.Field]
		if !okB || !okA {
			return TruthUnknown
		}
		return TruthFromBool(before != after)
	case OpTransitioned:
		if !e.Field.SupportsTransition() || e.From == e.To || previous == nil {
			return TruthUnknown
		}
		before, okB := previous[e.Field]
		after, okA := current[e.Field]
		if !okB || !okA {
			return TruthUnknown
		}
		return TruthFromBool(before == e.From && after == e.To)
	default:
		return TruthUnknown
	}
}

func (e ConstraintExpr) CanonicalValue() canonical.Value {
	switch e.Op {
	case OpAll, OpAny:
		items := make([]canonical.Value, len(e.Terms))
		for i, term := range e.Terms {
			items[i] = term.CanonicalValue()
		}
		return canonical.Seq(canonical.String(string(e.Op)), canonical.Seq(items...))
	case OpNot:
		return canonical.Seq(canonical.String("not"), e.Term.CanonicalValue())
	case OpEq:
		return canonical.Seq(canonical.String("eq"), canonical.String(string(e.Field)), e.Value.CanonicalValue())
	case OpIn:
		vals := make([]canonical.Value, len(e.Values))
		for i, v := range e.Values {
			vals[i] = v.CanonicalValue()
		}
		return canonical.Seq(canonical.String("in"), canonical.String(string(e.Field)), canonical.Seq(vals...))
	case OpExists:
		return canonical.Seq(canonical.String("exists"), canonical.String(string(e.Field)))
	case OpChanged:
		return canonical.Seq(canonical.String("changed"), canonical.String(string(e.Field)))
	case OpTransitioned:
		return canonical.Seq(
			canonical.String("transitioned"),
			canonical.String(string(e.Field)),
			e.From.CanonicalValue(),
			e.To.CanonicalValue(),
		)
	default:
		return canonical.Null()
	}
}

func (e ConstraintExpr) MarshalJSON() ([]byte, error) {
	switch e.Op {
	case OpAll, OpAny:
		return codec.MarshalCanonical(struct {
			Op    ConstraintOp                      `json:"op"`
			Terms codec.NonNilSlice[ConstraintExpr] `json:"terms"`
		}{Op: e.Op, Terms: codec.NonNilSlice[ConstraintExpr](e.Terms)})
	case OpNot:
		return codec.MarshalCanonical(struct {
			Op   ConstraintOp    `json:"op"`
			Term *ConstraintExpr `json:"term"`
		}{Op: e.Op, Term: e.Term})
	case OpEq:
		return codec.MarshalCanonical(struct {
			Op    ConstraintOp    `json:"op"`
			Field ConstraintField `json:"field"`
			Value ConstraintValue `json:"value"`
		}{Op: e.Op, Field: e.Field, Value: e.Value})
	case OpIn:
		return codec.MarshalCanonical(struct {
			Op     ConstraintOp                       `json:"op"`
			Field  ConstraintField                    `json:"field"`
			Values codec.NonNilSlice[ConstraintValue] `json:"values"`
		}{Op: e.Op, Field: e.Field, Values: codec.NonNilSlice[ConstraintValue](e.Values)})
	case OpExists, OpChanged:
		return codec.MarshalCanonical(struct {
			Op    ConstraintOp    `json:"op"`
			Field ConstraintField `json:"field"`
		}{Op: e.Op, Field: e.Field})
	case OpTransitioned:
		return codec.MarshalCanonical(struct {
			Op    ConstraintOp    `json:"op"`
			Field ConstraintField `json:"field"`
			From  ConstraintValue `json:"from"`
			To    ConstraintValue `json:"to"`
		}{Op: e.Op, Field: e.Field, From: e.From, To: e.To})
	default:
		return nil, NewError(ErrorInvalidInput, "unknown constraint op")
	}
}

func (e *ConstraintExpr) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "op")
	if err != nil {
		return err
	}
	switch ConstraintOp(tag) {
	case OpAll, OpAny:
		var v struct {
			Op    ConstraintOp     `json:"op"`
			Terms []ConstraintExpr `json:"terms"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*e = ConstraintExpr{Op: v.Op, Terms: v.Terms}
		return nil
	case OpNot:
		var v struct {
			Op   ConstraintOp    `json:"op"`
			Term *ConstraintExpr `json:"term"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		if v.Term == nil {
			return NewError(ErrorInvalidInput, "not constraint requires term")
		}
		*e = ConstraintExpr{Op: OpNot, Term: v.Term}
		return nil
	case OpEq:
		var v struct {
			Op    ConstraintOp    `json:"op"`
			Field ConstraintField `json:"field"`
			Value ConstraintValue `json:"value"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*e = ConstraintExpr{Op: OpEq, Field: v.Field, Value: v.Value}
		return nil
	case OpIn:
		var v struct {
			Op     ConstraintOp      `json:"op"`
			Field  ConstraintField   `json:"field"`
			Values []ConstraintValue `json:"values"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*e = ConstraintExpr{Op: OpIn, Field: v.Field, Values: v.Values}
		return nil
	case OpExists, OpChanged:
		var v struct {
			Op    ConstraintOp    `json:"op"`
			Field ConstraintField `json:"field"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*e = ConstraintExpr{Op: v.Op, Field: v.Field}
		return nil
	case OpTransitioned:
		var v struct {
			Op    ConstraintOp    `json:"op"`
			Field ConstraintField `json:"field"`
			From  ConstraintValue `json:"from"`
			To    ConstraintValue `json:"to"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*e = ConstraintExpr{Op: OpTransitioned, Field: v.Field, From: v.From, To: v.To}
		return nil
	default:
		return fmt.Errorf("%w: op=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

// ApplicabilityExpr is adjacently tagged: {"kind":"always"} or {"kind":"constraint","expr":{...}}.
type ApplicabilityKind string

const (
	ApplicabilityKindAlways     ApplicabilityKind = "always"
	ApplicabilityKindConstraint ApplicabilityKind = "constraint"
)

type ApplicabilityExpr struct {
	Kind       ApplicabilityKind
	Constraint *ConstraintExpr
}

func ApplicabilityAlways() ApplicabilityExpr { return ApplicabilityExpr{Kind: ApplicabilityKindAlways} }
func ApplicabilityConstraint(expr ConstraintExpr) ApplicabilityExpr {
	return ApplicabilityExpr{Kind: ApplicabilityKindConstraint, Constraint: &expr}
}

func (a ApplicabilityExpr) Equal(other ApplicabilityExpr) bool {
	if a.Kind != other.Kind {
		return false
	}
	if a.Kind == ApplicabilityKindAlways {
		return true
	}
	if a.Constraint == nil || other.Constraint == nil {
		return a.Constraint == other.Constraint
	}
	return a.Constraint.Equal(*other.Constraint)
}

// Clone returns a deep copy of a.
func (a ApplicabilityExpr) Clone() ApplicabilityExpr {
	out := a
	if a.Constraint != nil {
		c := a.Constraint.Clone()
		out.Constraint = &c
	}
	return out
}

func (a ApplicabilityExpr) Validate() error {
	switch a.Kind {
	case ApplicabilityKindAlways:
		if a.Constraint != nil {
			return NewError(ErrorInvalidInput, "always applicability must not carry constraint")
		}
		return nil
	case ApplicabilityKindConstraint:
		if a.Constraint == nil {
			return NewError(ErrorInvalidInput, "constraint applicability requires expr")
		}
		return a.Constraint.Validate()
	default:
		return NewError(ErrorInvalidInput, "invalid applicability kind")
	}
}

func (a ApplicabilityExpr) Evaluate(current ConstraintState, previous *ConstraintState) ConstraintTruth {
	if a.Kind == ApplicabilityKindAlways {
		return TruthTrue
	}
	if a.Kind == ApplicabilityKindConstraint && a.Constraint != nil {
		return a.Constraint.Evaluate(current, previous)
	}
	return TruthUnknown
}

func (a ApplicabilityExpr) CanonicalValue() canonical.Value {
	if a.Kind == ApplicabilityKindAlways {
		return canonical.Seq(canonical.String("always"))
	}
	return canonical.Seq(canonical.String("constraint"), a.Constraint.CanonicalValue())
}

func (a ApplicabilityExpr) MarshalJSON() ([]byte, error) {
	if err := a.Validate(); err != nil {
		return nil, err
	}
	if a.Kind == ApplicabilityKindAlways {
		return codec.MarshalAdjacent("kind", "always", "expr", nil, false)
	}
	return codec.MarshalAdjacent("kind", "constraint", "expr", a.Constraint, true)
}

func (a *ApplicabilityExpr) UnmarshalJSON(data []byte) error {
	tag, content, hasContent, err := codec.UnmarshalAdjacent(data, "kind", "expr")
	if err != nil {
		return err
	}
	switch ApplicabilityKind(tag) {
	case ApplicabilityKindAlways:
		if hasContent {
			return NewError(ErrorInvalidInput, "always applicability must not have expr")
		}
		*a = ApplicabilityAlways()
		return nil
	case ApplicabilityKindConstraint:
		if !hasContent {
			return NewError(ErrorInvalidInput, "constraint applicability requires expr")
		}
		var expr ConstraintExpr
		if err := codec.UnmarshalStrict(content, &expr); err != nil {
			return err
		}
		*a = ApplicabilityConstraint(expr)
		return nil
	default:
		return fmt.Errorf("%w: kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

// --- LLM Whitelist Constraint Sanitizer ---
// Only allows {phase_kind (12 closed values), verifier_state (4 closed values), revision_active (bool)}.

func IsValidClosedLLMConstraintValue(field ConstraintField, value ConstraintValue) bool {
	if field == FieldRevisionActive {
		return value.Kind == ConstraintValueBoolean
	}
	if value.Kind != ConstraintValueText {
		return false
	}
	switch field {
	case FieldPhaseKind:
		return PhaseKind(value.Text).Valid()
	case FieldVerifierState:
		return CheckpointVerifierState(value.Text).Valid()
	default:
		return false
	}
}

func IsAllowedLLMConstraint(expr ConstraintExpr) bool {
	switch expr.Op {
	case OpAll, OpAny:
		for _, term := range expr.Terms {
			if !IsAllowedLLMConstraint(term) {
				return false
			}
		}
		return true
	case OpNot:
		return expr.Term != nil && IsAllowedLLMConstraint(*expr.Term)
	case OpEq:
		return IsValidClosedLLMConstraintValue(expr.Field, expr.Value)
	case OpIn:
		for _, v := range expr.Values {
			if !IsValidClosedLLMConstraintValue(expr.Field, v) {
				return false
			}
		}
		return true
	case OpExists, OpChanged:
		return expr.Field == FieldPhaseKind || expr.Field == FieldVerifierState || expr.Field == FieldRevisionActive
	case OpTransitioned:
		return IsValidClosedLLMConstraintValue(expr.Field, expr.From) &&
			IsValidClosedLLMConstraintValue(expr.Field, expr.To)
	default:
		return false
	}
}

// NormalizeConstraintExpr sorts and deduplicates In value lists recursively.
func NormalizeConstraintExpr(expr *ConstraintExpr) {
	switch expr.Op {
	case OpAll, OpAny:
		for i := range expr.Terms {
			NormalizeConstraintExpr(&expr.Terms[i])
		}
	case OpNot:
		if expr.Term != nil {
			NormalizeConstraintExpr(expr.Term)
		}
	case OpIn:
		slices.SortFunc(expr.Values, func(a, b ConstraintValue) int { return a.Compare(b) })
		expr.Values = slices.Compact(expr.Values)
	}
}

// DefaultProcedureConstraintExpr returns Eq(revision_active, activeMatch).
func DefaultProcedureConstraintExpr(activeMatch bool) ConstraintExpr {
	return ConstraintEq(FieldRevisionActive, BoolValue(activeMatch))
}

// SanitizeLLMApplicability normalizes and enforces the closed LLM field whitelist,
// downgrading unsupported expressions to ApplicabilityAlways.
func SanitizeLLMApplicability(expr ApplicabilityExpr) ApplicabilityExpr {
	if expr.Kind != ApplicabilityKindConstraint || expr.Constraint == nil {
		return ApplicabilityAlways()
	}
	cp := *expr.Constraint
	NormalizeConstraintExpr(&cp)
	if cp.Validate() != nil || !IsAllowedLLMConstraint(cp) {
		return ApplicabilityAlways()
	}
	return ApplicabilityConstraint(cp)
}

// SanitizeLLMProcedureConstraint normalizes and enforces the closed LLM field whitelist,
// downgrading unsupported expressions to Eq(revision_active, activeMatch).
func SanitizeLLMProcedureConstraint(expr ConstraintExpr, activeMatch bool) ConstraintExpr {
	NormalizeConstraintExpr(&expr)
	if expr.Validate() != nil || !IsAllowedLLMConstraint(expr) {
		return DefaultProcedureConstraintExpr(activeMatch)
	}
	return expr
}
