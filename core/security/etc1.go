package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
)

const etc1Magic = "ETC1"

func etc1AppendHeader(dst []byte, tag string, version uint32) []byte {
	dst = append(dst, etc1Magic...)
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(tag)))
	dst = append(dst, tag...)
	dst = binary.BigEndian.AppendUint32(dst, version)
	return dst
}

func etc1AppendUint64Int(dst []byte, v uint64) []byte {
	dst = append(dst, 'I', 0, 0, 0, 0, 0, 0, 0, 0)
	return binary.BigEndian.AppendUint64(dst, v)
}

func etc1AppendString(dst []byte, s string) []byte {
	dst = append(dst, 'S')
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(s)))
	return append(dst, s...)
}

func etc1AppendBytes(dst []byte, b []byte) []byte {
	dst = append(dst, 'Y')
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(b)))
	return append(dst, b...)
}

func etc1AppendMapKey(dst []byte, k string) []byte {
	dst = binary.BigEndian.AppendUint64(dst, uint64(len(k)))
	return append(dst, k...)
}

func etc1EncodeBytes(domain string, version uint32, msg []byte) []byte {
	buf := make([]byte, 0, 4+8+len(domain)+4+1+8+len(msg))
	buf = etc1AppendHeader(buf, domain, version)
	buf = etc1AppendBytes(buf, msg)
	return buf
}

func etc1EncodeProtectedSecret(raw []byte, spans []RedactionSpan) []byte {
	buf := make([]byte, 0, 128+len(spans)*64)
	buf = etc1AppendHeader(buf, DomainProtectedSecret, RedactionRevision)

	buf = append(buf, 'M')
	buf = binary.BigEndian.AppendUint64(buf, 2)

	buf = etc1AppendMapKey(buf, "raw_length")
	buf = etc1AppendUint64Int(buf, uint64(len(raw)))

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
