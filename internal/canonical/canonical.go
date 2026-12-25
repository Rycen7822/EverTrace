package canonical

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"math/big"
	"slices"
	"strings"
)

const formatMagic = "ETC1"

var (
	ErrEmptySchemaTag    = errors.New("canonical: schema tag must not be empty")
	ErrDuplicateMapKey   = errors.New("canonical: map contains a duplicate key")
	ErrLengthOverflow    = errors.New("canonical: value length exceeds supported encoding")
	ErrInvalidByteStream = errors.New("canonical: byte stream is invalid, incomplete or excessive")
	ErrInvalidValue      = errors.New("canonical: invalid value kind")
)

// Int128 represents a signed 128-bit two's-complement integer matching Rust i128.
type Int128 struct {
	Hi int64
	Lo uint64
}

// FromInt64 sign-extends a signed 64-bit integer into Int128.
func FromInt64(v int64) Int128 {
	if v < 0 {
		return Int128{Hi: -1, Lo: uint64(v)}
	}
	return Int128{Hi: 0, Lo: uint64(v)}
}

// FromUint64 zero-extends an unsigned 64-bit integer into Int128.
func FromUint64(v uint64) Int128 {
	return Int128{Hi: 0, Lo: v}
}

// Bytes returns the 16-byte big-endian two's-complement representation.
func (v Int128) Bytes() [16]byte {
	var out [16]byte
	binary.BigEndian.PutUint64(out[0:8], uint64(v.Hi))
	binary.BigEndian.PutUint64(out[8:16], v.Lo)
	return out
}

var (
	minInt128Big = new(big.Int).Neg(new(big.Int).Lsh(big.NewInt(1), 127))
	maxInt128Big = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 127), big.NewInt(1))
	twoPow128Big = new(big.Int).Lsh(big.NewInt(1), 128)
)

// ParseInt128 parses a base-10 signed 128-bit integer string.
func ParseInt128(s string) (Int128, error) {
	if s == "" {
		return Int128{}, ErrInvalidValue
	}
	n, ok := new(big.Int).SetString(s, 10)
	if !ok || n.Cmp(minInt128Big) < 0 || n.Cmp(maxInt128Big) > 0 {
		return Int128{}, ErrInvalidValue
	}
	if n.Sign() < 0 {
		n.Add(n, twoPow128Big)
	}
	var buf [16]byte
	n.FillBytes(buf[:])
	return Int128{
		Hi: int64(binary.BigEndian.Uint64(buf[0:8])),
		Lo: binary.BigEndian.Uint64(buf[8:16]),
	}, nil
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

// Encode produces deterministic ETC1 canonical bytes:
// b"ETC1" || u64be(len(tag)) || tag || u32be(ver) || value.
func Encode(schemaTag string, schemaVersion uint32, val Value) ([]byte, error) {
	out, err := encodeHeader(schemaTag, schemaVersion)
	if err != nil {
		return nil, err
	}
	if err := encodeValue(val, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// SHA256 encodes val under (schemaTag, schemaVersion) and returns its SHA-256 digest.
func SHA256(schemaTag string, schemaVersion uint32, val Value) ([32]byte, error) {
	encoded, err := Encode(schemaTag, schemaVersion, val)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(encoded), nil
}

// HMACSHA256 encodes val under (schemaTag, schemaVersion) and returns its HMAC-SHA-256 digest.
func HMACSHA256(key []byte, schemaTag string, schemaVersion uint32, val Value) ([32]byte, error) {
	encoded, err := Encode(schemaTag, schemaVersion, val)
	if err != nil {
		return [32]byte{}, err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(encoded)
	var out [32]byte
	mac.Sum(out[:0])
	return out, nil
}

// BytesHasher streams one declared root-map Bytes field through SHA-256 without
// retaining its full byte slice in memory, producing byte-for-byte parity with SHA256.
type BytesHasher struct {
	checksum  hash.Hash
	suffix    []byte
	remaining uint64
	finished  bool
}

// NewBytesHasher creates a streaming ETC1 SHA-256 hasher where entries[field]
// must be Bytes(empty), replaced by exactly length streamed bytes.
func NewBytesHasher(schemaTag string, schemaVersion uint32, entries []MapEntry, field string, length uint64) (*BytesHasher, error) {
	prefix, err := encodeHeader(schemaTag, schemaVersion)
	if err != nil {
		return nil, err
	}
	split, ok, err := encodeMap(entries, &prefix, true, field, length)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrInvalidByteStream
	}
	suffix := append([]byte(nil), prefix[split:]...)
	checksum := sha256.New()
	checksum.Write(prefix[:split])
	return &BytesHasher{
		checksum:  checksum,
		suffix:    suffix,
		remaining: length,
	}, nil
}

// Update feeds the next chunk of streamed field bytes into the digest.
func (h *BytesHasher) Update(p []byte) error {
	if h.finished {
		return ErrInvalidByteStream
	}
	n := uint64(len(p))
	if n > h.remaining {
		return ErrInvalidByteStream
	}
	h.remaining -= n
	h.checksum.Write(p)
	return nil
}

// Finish finalizes the digest after all expected bytes have been streamed.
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

func encodeHeader(schemaTag string, schemaVersion uint32) ([]byte, error) {
	if schemaTag == "" {
		return nil, ErrEmptySchemaTag
	}
	out := make([]byte, 0, 4+8+len(schemaTag)+4+64)
	out = append(out, formatMagic...)
	out = appendUint64(out, uint64(len(schemaTag)))
	out = append(out, schemaTag...)
	out = binary.BigEndian.AppendUint32(out, schemaVersion)
	return out, nil
}

func encodeValue(val Value, out *[]byte) error {
	switch val.Kind {
	case KindNull:
		*out = append(*out, 'N')
	case KindBool:
		*out = append(*out, 'B')
		if val.Bool {
			*out = append(*out, 1)
		} else {
			*out = append(*out, 0)
		}
	case KindInt:
		*out = append(*out, 'I')
		b := val.Int.Bytes()
		*out = append(*out, b[:]...)
	case KindString:
		*out = append(*out, 'S')
		*out = appendUint64(*out, uint64(len(val.Str)))
		*out = append(*out, val.Str...)
	case KindBytes:
		*out = append(*out, 'Y')
		*out = appendUint64(*out, uint64(len(val.Bytes)))
		*out = append(*out, val.Bytes...)
	case KindSeq:
		*out = append(*out, 'Q')
		*out = appendUint64(*out, uint64(len(val.Seq)))
		for _, item := range val.Seq {
			if err := encodeValue(item, out); err != nil {
				return err
			}
		}
	case KindMap:
		_, _, err := encodeMap(val.Map, out, false, "", 0)
		return err
	default:
		return ErrInvalidValue
	}
	return nil
}

func encodeMap(entries []MapEntry, out *[]byte, hasStream bool, streamField string, streamLen uint64) (int, bool, error) {
	*out = append(*out, 'M')
	*out = appendUint64(*out, uint64(len(entries)))

	sorted := make([]MapEntry, len(entries))
	copy(sorted, entries)
	slices.SortFunc(sorted, func(a, b MapEntry) int {
		return strings.Compare(a.Key, b.Key)
	})
	for i := 1; i < len(sorted); i++ {
		if sorted[i-1].Key == sorted[i].Key {
			return 0, false, ErrDuplicateMapKey
		}
	}

	split := 0
	foundStream := false
	for _, entry := range sorted {
		// Map keys are length-prefixed UTF-8 WITHOUT the 'S' tag.
		*out = appendUint64(*out, uint64(len(entry.Key)))
		*out = append(*out, entry.Key...)
		if hasStream && entry.Key == streamField {
			if entry.Value.Kind != KindBytes || len(entry.Value.Bytes) != 0 {
				return 0, false, ErrInvalidByteStream
			}
			*out = append(*out, 'Y')
			*out = appendUint64(*out, streamLen)
			split = len(*out)
			foundStream = true
		} else {
			if err := encodeValue(entry.Value, out); err != nil {
				return 0, false, err
			}
		}
	}
	return split, foundStream, nil
}

func appendUint64(dst []byte, v uint64) []byte {
	return binary.BigEndian.AppendUint64(dst, v)
}
