package codec

import (
	"bytes"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode/utf8"
)

var (
	ErrInvalidUTF8          = errors.New("codec: invalid utf-8")
	ErrTrailingData         = errors.New("codec: trailing tokens after json value")
	ErrDuplicateKey         = errors.New("codec: duplicate json object key")
	ErrUnknownField         = errors.New("codec: unknown json field")
	ErrMissingDiscriminator = errors.New("codec: missing discriminator field")
	ErrUnknownDiscriminator = errors.New("codec: unknown discriminator value")
)

var strictUnmarshalOpts = jsonv2.JoinOptions(
	jsonv1.DefaultOptionsV1(),
	jsonv2.RejectUnknownMembers(true),
	jsonv2.MatchCaseInsensitiveNames(false),
	jsonv1.MatchCaseSensitiveDelimiter(false),
	jsonv1.UnmarshalArrayFromAnyLength(false),
	jsonv1.ReportErrorsWithLegacySemantics(false),
	jsonv1.FormatByteArrayAsArray(true),
	jsontext.AllowDuplicateNames(false),
	jsontext.AllowInvalidUTF8(false),
)

var strictSyntaxOpts = jsonv2.JoinOptions(
	jsontext.AllowDuplicateNames(false),
	jsontext.AllowInvalidUTF8(false),
)

var canonicalMarshalOpts = jsonv2.JoinOptions(
	jsonv1.DefaultOptionsV1(),
	jsonv2.Deterministic(true),
	jsonv1.FormatByteArrayAsArray(true),
	jsontext.EscapeForHTML(false),
	jsontext.EscapeForJS(false),
	jsontext.AllowInvalidUTF8(false),
)

// UnmarshalStrict decodes a single JSON value from data into dst while enforcing:
//  1. Valid UTF-8 bytes and strings (rejects invalid UTF-8 and lone surrogates).
//  2. No unknown struct fields (case-sensitive field name matching).
//  3. No duplicate object keys at any nesting depth.
//  4. No trailing tokens after the first JSON value.
func UnmarshalStrict(data []byte, dst any) error {
	if !utf8.Valid(data) {
		return ErrInvalidUTF8
	}
	dec := jsontext.NewDecoder(bytes.NewReader(data), strictSyntaxOpts)
	if err := jsonv2.UnmarshalDecode(dec, dst, strictUnmarshalOpts); err != nil {
		return wrapDecodeError(err)
	}
	tok, err := dec.ReadToken()
	if err == nil {
		return fmt.Errorf("%w: unexpected %v", ErrTrailingData, tok.Kind())
	}
	if !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: %v", ErrTrailingData, err)
	}
	return nil
}

// MarshalCanonical serializes v deterministically without HTML escaping
// (<, >, & preserved literally) and without any trailing newline.
func MarshalCanonical(v any) ([]byte, error) {
	out, err := jsonv2.Marshal(v, canonicalMarshalOpts)
	if err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(out, []byte{'\n'}), nil
}

func wrapDecodeError(err error) error {
	if errors.Is(err, jsontext.ErrDuplicateName) {
		return fmt.Errorf("%w: %v", ErrDuplicateKey, err)
	}
	if errors.Is(err, jsonv2.ErrUnknownName) {
		return fmt.Errorf("%w: %v", ErrUnknownField, err)
	}
	var synErr *jsontext.SyntacticError
	if errors.As(err, &synErr) {
		msg := synErr.Error()
		if strings.Contains(msg, "invalid UTF-8") || strings.Contains(msg, "invalid surrogate") {
			return fmt.Errorf("%w: %v", ErrInvalidUTF8, err)
		}
	}
	return err
}

// Opt expresses a 3-state PATCH value:
//   - unset: Set=false, Valid=false
//   - explicit null: Set=true, Valid=false
//   - present value: Set=true, Valid=true
type Opt[T any] struct {
	Set   bool
	Valid bool
	Value T
}

// IsZero allows encoding/json `omitzero` to omit unset PATCH fields.
func (o Opt[T]) IsZero() bool { return !o.Set }

func (o *Opt[T]) UnmarshalJSON(data []byte) error {
	var zero T
	if !utf8.Valid(data) {
		return ErrInvalidUTF8
	}
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		o.Set = true
		o.Valid = false
		o.Value = zero
		return nil
	}
	var val T
	if err := UnmarshalStrict(data, &val); err != nil {
		return err
	}
	o.Set = true
	o.Valid = true
	o.Value = val
	return nil
}

func (o Opt[T]) MarshalJSON() ([]byte, error) {
	if !o.Set || !o.Valid {
		return []byte("null"), nil
	}
	return MarshalCanonical(o.Value)
}

// NonNilSlice always marshals empty or nil slices as JSON [] rather than null,
// matching Rust Vec<T> wire semantics.
type NonNilSlice[T any] []T

func (s NonNilSlice[T]) MarshalJSON() ([]byte, error) {
	if len(s) == 0 {
		return []byte("[]"), nil
	}
	return MarshalCanonical([]T(s))
}

func (s *NonNilSlice[T]) UnmarshalJSON(data []byte) error {
	var raw []T
	if err := UnmarshalStrict(data, &raw); err != nil {
		return err
	}
	if raw == nil {
		raw = make([]T, 0)
	}
	*s = NonNilSlice[T](raw)
	return nil
}

// PeekTag extracts a required string discriminator from a JSON object without
// rejecting sibling fields, while still enforcing valid UTF-8, no duplicate
// keys, case-sensitive key matching, and no trailing tokens.
func PeekTag(data []byte, tagField string) (string, error) {
	if !utf8.Valid(data) {
		return "", ErrInvalidUTF8
	}
	dec := jsontext.NewDecoder(bytes.NewReader(data), strictSyntaxOpts)
	tok, err := dec.ReadToken()
	if err != nil {
		return "", wrapDecodeError(err)
	}
	if tok.Kind() != '{' {
		return "", fmt.Errorf("%w: expected json object for %q", ErrMissingDiscriminator, tagField)
	}

	var found bool
	var tagVal string
	for dec.PeekKind() != '}' {
		keyTok, err := dec.ReadToken()
		if err != nil {
			return "", wrapDecodeError(err)
		}
		key := keyTok.String()
		valRaw, err := dec.ReadValue()
		if err != nil {
			return "", wrapDecodeError(err)
		}
		if key == tagField {
			if err := UnmarshalStrict(valRaw, &tagVal); err != nil {
				return "", fmt.Errorf("%w: field %q must be string: %v", ErrMissingDiscriminator, tagField, err)
			}
			found = true
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return "", wrapDecodeError(err)
	}
	if extra, err := dec.ReadToken(); err == nil {
		return "", fmt.Errorf("%w: unexpected %v", ErrTrailingData, extra.Kind())
	} else if !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("%w: %v", ErrTrailingData, err)
	}
	if !found {
		return "", fmt.Errorf("%w: %q", ErrMissingDiscriminator, tagField)
	}
	return tagVal, nil
}

// UnmarshalAdjacent strictly decodes an adjacently tagged JSON object
// (`{tagField: "...", [contentField: ...]}`), rejecting unknown fields,
// duplicate keys, invalid UTF-8, case-mismatched keys, and trailing tokens.
func UnmarshalAdjacent(data []byte, tagField, contentField string) (tag string, content jsonv1.RawMessage, hasContent bool, err error) {
	if !utf8.Valid(data) {
		return "", nil, false, ErrInvalidUTF8
	}
	dec := jsontext.NewDecoder(bytes.NewReader(data), strictSyntaxOpts)
	tok, err := dec.ReadToken()
	if err != nil {
		return "", nil, false, wrapDecodeError(err)
	}
	if tok.Kind() != '{' {
		return "", nil, false, fmt.Errorf("%w: expected json object for %q", ErrMissingDiscriminator, tagField)
	}

	var foundTag bool
	for dec.PeekKind() != '}' {
		keyTok, err := dec.ReadToken()
		if err != nil {
			return "", nil, false, wrapDecodeError(err)
		}
		key := keyTok.String()
		valRaw, err := dec.ReadValue()
		if err != nil {
			return "", nil, false, wrapDecodeError(err)
		}
		switch key {
		case tagField:
			if err := UnmarshalStrict(valRaw, &tag); err != nil {
				return "", nil, false, fmt.Errorf("%w: field %q must be string: %v", ErrMissingDiscriminator, tagField, err)
			}
			foundTag = true
		case contentField:
			content = append(jsonv1.RawMessage(nil), valRaw...)
			hasContent = true
		default:
			return "", nil, false, fmt.Errorf("%w: %q", ErrUnknownField, key)
		}
	}
	if _, err := dec.ReadToken(); err != nil {
		return "", nil, false, wrapDecodeError(err)
	}
	if extra, err := dec.ReadToken(); err == nil {
		return "", nil, false, fmt.Errorf("%w: unexpected %v", ErrTrailingData, extra.Kind())
	} else if !errors.Is(err, io.EOF) {
		return "", nil, false, fmt.Errorf("%w: %v", ErrTrailingData, err)
	}
	if !foundTag {
		return "", nil, false, fmt.Errorf("%w: %q", ErrMissingDiscriminator, tagField)
	}
	return tag, content, hasContent, nil
}

// MarshalAdjacent encodes an adjacently tagged enum object canonically.
func MarshalAdjacent(tagField, tagValue, contentField string, content any, includeContent bool) ([]byte, error) {
	var buf bytes.Buffer
	enc := jsontext.NewEncoder(&buf, jsontext.EscapeForHTML(false), jsontext.EscapeForJS(false))
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return nil, err
	}
	if err := enc.WriteToken(jsontext.String(tagField)); err != nil {
		return nil, err
	}
	if err := enc.WriteToken(jsontext.String(tagValue)); err != nil {
		return nil, err
	}
	if includeContent {
		if err := enc.WriteToken(jsontext.String(contentField)); err != nil {
			return nil, err
		}
		raw, err := MarshalCanonical(content)
		if err != nil {
			return nil, err
		}
		if err := enc.WriteValue(raw); err != nil {
			return nil, err
		}
	}
	if err := enc.WriteToken(jsontext.EndObject); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

// MarshalExternalVariant encodes an externally tagged enum variant `{"<key>":<payload>}`
// canonically without HTML/JS escaping or a trailing newline.
func MarshalExternalVariant(key string, payload any) ([]byte, error) {
	raw, err := MarshalCanonical(payload)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := jsontext.NewEncoder(&buf, jsontext.EscapeForHTML(false), jsontext.EscapeForJS(false))
	if err := enc.WriteToken(jsontext.BeginObject); err != nil {
		return nil, err
	}
	if err := enc.WriteToken(jsontext.String(key)); err != nil {
		return nil, err
	}
	if err := enc.WriteValue(raw); err != nil {
		return nil, err
	}
	if err := enc.WriteToken(jsontext.EndObject); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), nil
}

// UnmarshalExternalEnum strictly decodes an externally tagged Rust-style enum:
// either a JSON string unit variant (`"health"`) or a single-key JSON object
// (`{"variant":<body JSON>}`), enforcing valid UTF-8, no duplicate keys, and no
// trailing tokens.
func UnmarshalExternalEnum(data []byte) (variant string, body jsonv1.RawMessage, isUnit bool, err error) {
	if !utf8.Valid(data) {
		return "", nil, false, ErrInvalidUTF8
	}
	dec := jsontext.NewDecoder(bytes.NewReader(data), strictSyntaxOpts)
	tok, err := dec.ReadToken()
	if err != nil {
		return "", nil, false, wrapDecodeError(err)
	}
	switch tok.Kind() {
	case '"':
		variant = tok.String()
		if extra, err := dec.ReadToken(); err == nil {
			return "", nil, false, fmt.Errorf("%w: unexpected %v", ErrTrailingData, extra.Kind())
		} else if !errors.Is(err, io.EOF) {
			return "", nil, false, fmt.Errorf("%w: %v", ErrTrailingData, err)
		}
		return variant, nil, true, nil
	case '{':
		if dec.PeekKind() == '}' {
			return "", nil, false, fmt.Errorf("%w: empty enum object", ErrMissingDiscriminator)
		}
		keyTok, err := dec.ReadToken()
		if err != nil {
			return "", nil, false, wrapDecodeError(err)
		}
		key := keyTok.String()
		valRaw, err := dec.ReadValue()
		if err != nil {
			return "", nil, false, wrapDecodeError(err)
		}
		valCopy := append(jsonv1.RawMessage(nil), valRaw...)
		if dec.PeekKind() != '}' {
			return "", nil, false, fmt.Errorf("%w: external enum must have exactly one key", ErrUnknownField)
		}
		if _, err := dec.ReadToken(); err != nil {
			return "", nil, false, wrapDecodeError(err)
		}
		if extra, err := dec.ReadToken(); err == nil {
			return "", nil, false, fmt.Errorf("%w: unexpected %v", ErrTrailingData, extra.Kind())
		} else if !errors.Is(err, io.EOF) {
			return "", nil, false, fmt.Errorf("%w: %v", ErrTrailingData, err)
		}
		return key, valCopy, false, nil
	default:
		return "", nil, false, fmt.Errorf("%w: expected string or object enum", ErrMissingDiscriminator)
	}
}
