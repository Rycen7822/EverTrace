package canonical

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json/jsontext"
	"errors"
	"hash"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"evertrace/core/codec"
)

var (
	ErrEmptySchemaTag    = errors.New("canonical: schema tag must not be empty")
	ErrDuplicateMapKey   = errors.New("canonical: map contains a duplicate key")
	ErrInvalidByteStream = errors.New("canonical: byte stream is invalid, incomplete or excessive")
	ErrInvalidValue      = errors.New("canonical: invalid value kind")

	twoPow128 = new(big.Int).Lsh(big.NewInt(1), 128)
)

type Int128 struct {
	Hi int64
	Lo uint64
}

func FromInt64(v int64) Int128 {
	if v < 0 {
		return Int128{Hi: -1, Lo: uint64(v)}
	}
	return Int128{Hi: 0, Lo: uint64(v)}
}

func FromUint64(v uint64) Int128 {
	return Int128{Hi: 0, Lo: v}
}

func (v Int128) Bytes() [16]byte {
	var out [16]byte
	binary.BigEndian.PutUint64(out[0:8], uint64(v.Hi))
	binary.BigEndian.PutUint64(out[8:16], v.Lo)
	return out
}

func (v Int128) decimal() string {
	if v.Hi == 0 {
		return strconv.FormatUint(v.Lo, 10)
	}
	if v.Hi == -1 && v.Lo >= 1<<63 {
		return strconv.FormatInt(int64(v.Lo), 10)
	}
	b := v.Bytes()
	n := new(big.Int).SetBytes(b[:])
	if v.Hi < 0 {
		n.Sub(n, twoPow128)
	}
	return n.String()
}

type ValueKind uint8

const (
	KindNull ValueKind = iota
	KindBool
	KindInt
	KindString
	KindBytes
	KindSeq
	KindMap
)

type MapEntry struct {
	Key   string
	Value Value
}

type Value struct {
	Kind  ValueKind
	Bool  bool
	Int   Int128
	Str   string
	Bytes []byte
	Seq   []Value
	Map   []MapEntry
}

func Null() Value                      { return Value{Kind: KindNull} }
func Bool(v bool) Value                { return Value{Kind: KindBool, Bool: v} }
func Int(v Int128) Value               { return Value{Kind: KindInt, Int: v} }
func Int64(v int64) Value              { return Value{Kind: KindInt, Int: FromInt64(v)} }
func Uint64(v uint64) Value            { return Value{Kind: KindInt, Int: FromUint64(v)} }
func String(v string) Value            { return Value{Kind: KindString, Str: v} }
func Bytes(v []byte) Value             { return Value{Kind: KindBytes, Bytes: v} }
func Seq(items ...Value) Value         { return Value{Kind: KindSeq, Seq: items} }
func Map(entries ...MapEntry) Value    { return Value{Kind: KindMap, Map: entries} }
func Entry(k string, v Value) MapEntry { return MapEntry{Key: k, Value: v} }

type canonicalBytesJSON struct {
	Hex string `json:"$b"`
}

func toJSONValue(val Value) (any, error) {
	switch val.Kind {
	case KindNull:
		return nil, nil
	case KindBool:
		return val.Bool, nil
	case KindInt:
		return jsontext.Value(val.Int.decimal()), nil
	case KindString:
		return val.Str, nil
	case KindBytes:
		return canonicalBytesJSON{Hex: hex.EncodeToString(val.Bytes)}, nil
	case KindSeq:
		items := make([]any, len(val.Seq))
		for i, item := range val.Seq {
			v, err := toJSONValue(item)
			if err != nil {
				return nil, err
			}
			items[i] = v
		}
		return items, nil
	case KindMap:
		m := make(map[string]any, len(val.Map))
		for _, entry := range val.Map {
			if _, dup := m[entry.Key]; dup {
				return nil, ErrDuplicateMapKey
			}
			v, err := toJSONValue(entry.Value)
			if err != nil {
				return nil, err
			}
			m[entry.Key] = v
		}
		return m, nil
	default:
		return nil, ErrInvalidValue
	}
}

func Encode(schemaTag string, schemaVersion uint32, val Value) ([]byte, error) {
	if schemaTag == "" {
		return nil, ErrEmptySchemaTag
	}
	jv, err := toJSONValue(val)
	if err != nil {
		return nil, err
	}
	return codec.MarshalCanonicalEnvelope(schemaTag, schemaVersion, jv)
}

func SHA256(schemaTag string, schemaVersion uint32, val Value) ([32]byte, error) {
	if schemaTag == "" {
		return [32]byte{}, ErrEmptySchemaTag
	}
	jv, err := toJSONValue(val)
	if err != nil {
		return [32]byte{}, err
	}
	return codec.SHA256Canonical(schemaTag, schemaVersion, jv)
}

func HMACSHA256(key []byte, schemaTag string, schemaVersion uint32, val Value) ([32]byte, error) {
	if schemaTag == "" {
		return [32]byte{}, ErrEmptySchemaTag
	}
	jv, err := toJSONValue(val)
	if err != nil {
		return [32]byte{}, err
	}
	return codec.HMACCanonical(key, schemaTag, schemaVersion, jv)
}

type BytesHasher struct {
	checksum  hash.Hash
	suffix    []byte
	remaining uint64
	finished  bool
}

// NewBytesHasher creates a streaming canonical-JSON SHA-256 hasher where entries[field]
// must be Bytes(empty), replaced by exactly length streamed bytes.
func NewBytesHasher(schemaTag string, schemaVersion uint32, entries []MapEntry, field string, length uint64) (*BytesHasher, error) {
	if schemaTag == "" {
		return nil, ErrEmptySchemaTag
	}
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b MapEntry) int {
		return strings.Compare(a.Key, b.Key)
	})
	for i := 1; i < len(sorted); i++ {
		if sorted[i-1].Key == sorted[i].Key {
			return nil, ErrDuplicateMapKey
		}
	}

	tagJSON, err := codec.MarshalCanonical(schemaTag)
	if err != nil {
		return nil, err
	}
	var prefix, suffix bytes.Buffer
	prefix.WriteString(`{"schema_tag":`)
	prefix.Write(tagJSON)
	prefix.WriteString(`,"schema_version":`)
	prefix.WriteString(strconv.FormatUint(uint64(schemaVersion), 10))
	prefix.WriteString(`,"value":{`)

	buf := &prefix
	foundStream := false
	for i, entry := range sorted {
		if i > 0 {
			buf.WriteByte(',')
		}
		keyJSON, err := codec.MarshalCanonical(entry.Key)
		if err != nil {
			return nil, err
		}
		buf.Write(keyJSON)
		buf.WriteByte(':')
		if entry.Key == field {
			if entry.Value.Kind != KindBytes || len(entry.Value.Bytes) != 0 {
				return nil, ErrInvalidByteStream
			}
			buf.WriteString(`{"$b":"`)
			buf = &suffix
			buf.WriteString(`"}`)
			foundStream = true
			continue
		}
		jv, err := toJSONValue(entry.Value)
		if err != nil {
			return nil, err
		}
		valJSON, err := codec.MarshalCanonical(jv)
		if err != nil {
			return nil, err
		}
		buf.Write(valJSON)
	}
	if !foundStream {
		return nil, ErrInvalidByteStream
	}
	suffix.WriteString(`}}`)

	checksum := sha256.New()
	checksum.Write(prefix.Bytes())
	return &BytesHasher{
		checksum:  checksum,
		suffix:    suffix.Bytes(),
		remaining: length,
	}, nil
}

func (h *BytesHasher) Update(p []byte) error {
	if h.finished {
		return ErrInvalidByteStream
	}
	n := uint64(len(p))
	if n > h.remaining {
		return ErrInvalidByteStream
	}
	h.remaining -= n
	if len(p) > 0 {
		dst := make([]byte, hex.EncodedLen(len(p)))
		hex.Encode(dst, p)
		h.checksum.Write(dst)
	}
	return nil
}

func (h *BytesHasher) Finish() ([32]byte, error) {
	if h.finished || h.remaining != 0 {
		return [32]byte{}, ErrInvalidByteStream
	}
	h.finished = true
	h.checksum.Write(h.suffix)
	var out [32]byte
	h.checksum.Sum(out[:0])
	return out, nil
}
