package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

const etc1Magic = "ETC1"

// etc1AppendHeader appends the canonical ETC1 framing header:
// "ETC1" || u64be(len(tag)) || tag || u32be(version).
func etc1AppendHeader(dst []byte, tag string, version uint32) []byte {
	dst = append(dst, etc1Magic...)
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(tag)))
	dst = append(dst, tag...)
	dst = binary.BigEndian.AppendUint32(dst, version)
	return dst
}

// etc1AppendUint64Int appends a non-negative uint64 as an ETC1 16-byte
// big-endian signed two's-complement i128: 'I' || 8 zero bytes || u64be(v).
func etc1AppendUint64Int(dst []byte, v uint64) []byte {
	dst = append(dst, 'I', 0, 0, 0, 0, 0, 0, 0, 0)
	return binary.BigEndian.AppendUint64(dst, v)
}

// etc1AppendString appends an ETC1 string value: 'S' || u64be(len(s)) || s.
func etc1AppendString(dst []byte, s string) []byte {
	dst = append(dst, 'S')
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(s)))
	return append(dst, s...)
}

// etc1AppendBytes appends an ETC1 bytes value: 'Y' || u64be(len(b)) || b.
func etc1AppendBytes(dst []byte, b []byte) []byte {
	dst = append(dst, 'Y')
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(b)))
	return append(dst, b...)
}

// etc1AppendMapKey appends a raw ETC1 map key (no 'S' tag): u64be(len(k)) || k.
func etc1AppendMapKey(dst []byte, k string) []byte {
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(k)))
	return append(dst, k...)
}

// etc1EncodeBytes encodes a single ETC1 Bytes payload for domain-separated HMACs.
func etc1EncodeBytes(domain string, version uint32, msg []byte) []byte {
	buf := make([]byte, 0, 4+8+len(domain)+4+1+8+len(msg))
	buf = etc1AppendHeader(buf, domain, version)
	buf = etc1AppendBytes(buf, msg)
	return buf
}

// etc1EncodeProtectedSecret encodes the exact canonical structure hashed for
// evertrace.protected_secret (v2):
//
//	Map{"raw_length": Int(rawLen), "spans": Seq[Map{"bytes": Bytes, "end": Int, "kind": String, "start": Int}]}
//
// Map keys are written in strict UTF-8 ascending byte order:
// root: "raw_length" < "spans"; span: "bytes" < "end" < "kind" < "start".
func etc1EncodeProtectedSecret(raw []byte, spans []RedactionSpan) []byte {
	buf := make([]byte, 0, 128+len(spans)*64)
	buf = etc1AppendHeader(buf, DomainProtectedSecret, RedactionRevision)

	// Root map (2 entries)
	buf = append(buf, 'M')
	buf = binary.BigEndian.AppendUint64(buf, 2)

	// Entry 1: "raw_length"
	buf = etc1AppendMapKey(buf, "raw_length")
	buf = etc1AppendUint64Int(buf, uint64(len(raw)))

	// Entry 2: "spans"
	buf = etc1AppendMapKey(buf, "spans")
	buf = append(buf, 'Q')
	buf = binary.BigEndian.AppendUint64(buf, uint64(len(spans)))
	for _, sp := range spans {
		buf = append(buf, 'M')
		buf = binary.BigEndian.AppendUint64(buf, 4)

		buf = etc1AppendMapKey(buf, "bytes")
		buf = etc1AppendBytes(buf, raw[sp.Start:sp.End])

		buf = etc1AppendMapKey(buf, "end")
		buf = etc1AppendUint64Int(buf, uint64(sp.End))

		buf = etc1AppendMapKey(buf, "kind")
		buf = etc1AppendString(buf, string(sp.Kind))

		buf = etc1AppendMapKey(buf, "start")
		buf = etc1AppendUint64Int(buf, uint64(sp.Start))
	}
	return buf
}

func hmacSHA256Raw(key []byte, encoded []byte) [32]byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(encoded)
	var out [32]byte
	mac.Sum(out[:0])
	return out
}
