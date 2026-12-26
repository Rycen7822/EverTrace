package codec

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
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

// UnmarshalStrict decodes one JSON value, rejecting invalid UTF-8, unknown/case-mismatched fields,
// duplicate keys, and trailing tokens.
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

type canonicalDigestEnvelope struct {
	SchemaTag     string `json:"schema_tag"`
	SchemaVersion uint32 `json:"schema_version"`
	Value         any    `json:"value"`
}

// MarshalCanonicalEnvelope serializes a versioned domain-separated value as canonical JSON.
func MarshalCanonicalEnvelope(schemaTag string, schemaVersion uint32, v any) ([]byte, error) {
	if schemaTag == "" {
		return nil, errors.New("codec: schema tag must not be empty")
	}
	return MarshalCanonical(canonicalDigestEnvelope{
		SchemaTag:     schemaTag,
		SchemaVersion: schemaVersion,
		Value:         v,
	})
}

// SHA256Canonical hashes a domain-separated value serialized via MarshalCanonical.
func SHA256Canonical(schemaTag string, schemaVersion uint32, v any) ([32]byte, error) {
	encoded, err := MarshalCanonicalEnvelope(schemaTag, schemaVersion, v)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// HMACCanonical computes HMAC-SHA256 over a domain-separated value serialized via MarshalCanonical.
func HMACCanonical(key []byte, schemaTag string, schemaVersion uint32, v any) ([32]byte, error) {
	encoded, err := MarshalCanonicalEnvelope(schemaTag, schemaVersion, v)
	if err != nil {
		return [32]byte{}, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(encoded)
	var out [32]byte
	mac.Sum(out[:0])
	return out, nil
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

// Opt is a 3-state JSON value: unset (!Set), explicit null (Set && !Valid), or present (Set && Valid).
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
