package model

import (
	"slices"
	"strings"

	"evertrace/core/codec"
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
	FieldPhaseKind      ConstraintField = "phase_kind"
	FieldRevisionActive ConstraintField = "revision_active"
	FieldVerifierState  ConstraintField = "verifier_state"
	FieldPhase          ConstraintField = "phase"
)

var constraintFieldOrder = [...]ConstraintField{
	FieldPhaseKind,
	FieldRevisionActive,
	FieldVerifierState,
	FieldPhase,
}

func ConstraintFieldOrder() []ConstraintField {
	out := make([]ConstraintField, len(constraintFieldOrder))
	copy(out, constraintFieldOrder[:])
	return out
}

func (f ConstraintField) OrderIndex() int {
	return f.order()
}

func (f ConstraintField) order() int {
	switch f {
	case FieldPhaseKind:
		return 0
	case FieldRevisionActive:
		return 1
	case FieldVerifierState:
		return 2
	case FieldPhase:
		return 3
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
	return f.Valid()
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

func (k *ConstraintValueKind) UnmarshalText(b []byte) error {
	v := ConstraintValueKind(b)
	if v != ConstraintValueText && v != ConstraintValueBoolean {
		return NewError(ErrorInvalidInput, "invalid constraint value kind")
	}
	*k = v
	return nil
}

type ConstraintValue struct {
	Kind    ConstraintValueKind `json:"kind"`
	Text    string              `json:"text,omitempty"`
	Boolean bool                `json:"boolean,omitempty"`
}

func TextValue(s string) ConstraintValue { return ConstraintValue{Kind: ConstraintValueText, Text: s} }
func BoolValue(b bool) ConstraintValue {
	return ConstraintValue{Kind: ConstraintValueBoolean, Boolean: b}
}

func (v ConstraintValue) Validate() error {
	switch v.Kind {
	case ConstraintValueText:
		if v.Boolean || len(v.Text) == 0 || len(v.Text) > MaxConstraintValueBytes || codec.HasControlRune(v.Text) {
			return NewError(ErrorInvalidInput, "invalid constraint text value")
		}
		return nil
	case ConstraintValueBoolean:
		if v.Text != "" {
			return NewError(ErrorInvalidInput, "invalid constraint boolean value")
		}
		return nil
	default:
		return NewError(ErrorInvalidInput, "invalid constraint value kind")
	}
}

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

func (op *ConstraintOp) UnmarshalText(b []byte) error {
	switch v := ConstraintOp(b); v {
	case OpAll, OpAny, OpNot, OpEq, OpIn, OpExists, OpChanged, OpTransitioned:
		*op = v
		return nil
	default:
		return NewError(ErrorInvalidInput, "unknown constraint op")
	}
}

type ConstraintExpr struct {
	Op     ConstraintOp      `json:"op"`
	Terms  []ConstraintExpr  `json:"terms,omitempty"`
	Term   *ConstraintExpr   `json:"term,omitempty"`
	Field  ConstraintField   `json:"field,omitempty"`
	Value  ConstraintValue   `json:"value,omitzero"`
	Values []ConstraintValue `json:"values,omitempty"`
	From   ConstraintValue   `json:"from,omitzero"`
	To     ConstraintValue   `json:"to,omitzero"`
}

func ConstraintAll(terms ...ConstraintExpr) ConstraintExpr {
	return ConstraintExpr{Op: OpAll, Terms: terms}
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

// Evaluate uses Kleene 3-valued logic where any unobserved field (including OpExists) yields TruthUnknown.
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

type ApplicabilityKind string

const (
	ApplicabilityKindAlways     ApplicabilityKind = "always"
	ApplicabilityKindConstraint ApplicabilityKind = "constraint"
)

func (k *ApplicabilityKind) UnmarshalText(b []byte) error {
	v := ApplicabilityKind(b)
	if v != ApplicabilityKindAlways && v != ApplicabilityKindConstraint {
		return NewError(ErrorInvalidInput, "invalid applicability kind")
	}
	*k = v
	return nil
}

type ApplicabilityExpr struct {
	Kind       ApplicabilityKind `json:"kind"`
	Constraint *ConstraintExpr   `json:"expr,omitempty"`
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

func DefaultProcedureConstraintExpr(activeMatch bool) ConstraintExpr {
	return ConstraintEq(FieldRevisionActive, BoolValue(activeMatch))
}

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

func SanitizeLLMProcedureConstraint(expr ConstraintExpr, activeMatch bool) ConstraintExpr {
	NormalizeConstraintExpr(&expr)
	if expr.Validate() != nil || !IsAllowedLLMConstraint(expr) {
		return DefaultProcedureConstraintExpr(activeMatch)
	}
	return expr
}
