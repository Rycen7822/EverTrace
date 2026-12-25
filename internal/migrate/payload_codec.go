package migrate

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"unicode/utf8"

	"github.com/klauspost/compress/zstd"
)

const (
	// TagZstdPlain identifies a plain (dictionary-free) zstd payload BLOB.
	TagZstdPlain byte = 0x01
	// TagZstdDictV1 identifies a zstd payload BLOB compressed with raw dictionary SchemaDictV1.
	TagZstdDictV1 byte = 0x02
	// PayloadHeaderLen is the 5-byte binary prefix: [codec_tag:1][raw_len_le:4].
	PayloadHeaderLen = 5
	// MaxDecompressedBytes is the strict 32 MiB hard upper bound matching Rust payload_codec.rs.
	MaxDecompressedBytes uint32 = 32 * 1024 * 1024

	// SchemaDictV1SHA256 is the immutable SHA-256 hex digest of SchemaDictV1 (3,809 B).
	SchemaDictV1SHA256 = "6e7b3d8545d68e1588a44dd63dc288f6da9dc392a578e62a045f3e6c869068a1"
)

var (
	ErrCorruptPayload       = errors.New("migrate: corrupt legacy payload_json")
	ErrCorruptSeq           = errors.New("migrate: corrupt legacy 8-byte sequence blob")
	ErrSeqOverflow          = errors.New("migrate: legacy u64 sequence overflows int64")
	ErrUnsupportedSchema    = errors.New("migrate: unsupported legacy sqlite header or schema version")
	ErrSourceMutated        = errors.New("migrate: source database sha256 changed during read-only migration")
	ErrWriterAlreadyRunning = errors.New("migrate: legacy writer lock is held by another process")
	ErrUnsafePath           = errors.New("migrate: unsafe filesystem path or symlink")
	ErrTargetNotEmpty       = errors.New("migrate: target data directory already exists and is not empty")
	ErrParityMismatch       = errors.New("migrate: post-migration parity or integrity verification failed")
	ErrInvalidOptions       = errors.New("migrate: invalid migration options")
)

// SchemaDictV1 is the exact immutable 3,809-byte raw content dictionary from
// Rust crates/evertrace-store/src/payload_codec.rs:32-75 (no zstd magic header, dictID=0).
var SchemaDictV1 = []byte(
	`{"kind":"source_receipt_recorded","value":{"source_receipt_id":"src:","source_observation_id":"obs:",` +
		`"source_instance_id":"session-pi:","source_kind":"pi_session_jsonl","codex_session_jsonl","pi_hook","codex_hook",` +
		`"identity_domain":"pi-session-jsonl-v1","source_ref":"session:","source_session_ref":"","source_revision":"",` +
		`"source_record_identity":"bytes:","identity_strength":"stable_source_sequence","source_sequence":0,` +
		`"source_sequence_origin":0,"task_id":null,"repository_instance_id":"repo:","worktree_instance_id":"wt:",` +
		`"source_byte_range":{"start":0,"end":0},"spool_byte_range":{"start":0,"end":0},"source_revision_mode":"append",` +
		`"previous_source_revision":null,"close_watermark":null,"observation_role":"state_probe","intent","result","message","other",` +
		`"unsupported_record_classification":null,"capture_completeness":"complete","archive_mode":"external_indexed","exact","redacted",` +
		`"cas_ref":"","protected_length":0,"protected_presentation":null,"original_length":0,"protected_secret_digest":null,` +
		`"redaction_spans":[],"adapter_revision":1,"adapter_manifest_ref":"pi-session-import-v1","codex-session-import-v1",` +
		`"eligible_event_manifest_ref":"pi-session-import-events-v1","parser_revision":1,"canonicalization_revision":1,` +
		`"detector_revision":1,"redaction_revision":1,"protection_key_generation":1,"event_time_us":17,"recorded_at_us":17,` +
		`"event_time_provenance":{"kind":"source_timestamp","source_field":"timestamp"},"lifecycle":null}}` +
		`{"kind":"source_observation_recorded","value":{"source_observation_id":"obs:","source_instance_id":"session-pi:",` +
		`"source_revision":"","source_record_identity":"bytes:","observation_role":"state_probe","identity_strength":"stable_source_sequence",` +
		`"payload_fingerprint":"","source_receipt_ref":"src:","source_role":"imported","host","content_trust":"imported_claim","observed",` +
		`"capture_completeness":"complete","adapter_revision":1,"parser_revision":1,"canonicalization_revision":1,` +
		`"detector_revision":1,"redaction_revision":1,"correlation":{"occurrence_schema_version":1,"host_instance_id":null,` +
		`"host_trace_lineage_id":null,"host_lane_key":null,"canonical_event_family":null,"native_request_id":null,` +
		`"physical_execution_ordinal":null,"pairing_role":"state_probe","field_provenance":[],"adapter_manifest_ref":"pi-session-import-v1",` +
		`"adapter_revision":1,"strong_gate_receipt_ref":null,"admission":"unavailable","partial_correlation_ref":null,` +
		`"possible_duplicate_group_id":null},"scope_effect_claims":[],"source_local_evidence":null}}` +
		`{"kind":"dirty_target","value":{"target_kind":"evidence_surface","physical_normalization","capture_reconciliation",` +
		`"target_id":"obs:","algorithm_revision":"evidence-surface-v1","physical-normalization-v1","source_watermark":}}` +
		`{"kind":"source_ingest_watermark","value":{"source_instance_id":"session-pi:","source_revision":"",` +
		`"source_sequence":,"confirmed_prefix_digest":"","earlier_prefix":null}}` +
		`{"kind":"evidence_surface_recorded","value":{"source_observation_revision_ref":"obs:","source_role":"imported",` +
		`"content_trust":"imported_claim","instruction_authority":"none","task_id":null,"repository_instance_id":"repo:",` +
		`"worktree_instance_id":"wt:","event_time_us":17,"recorded_at_us":17,"source_sequence":,"capture_completeness":"complete",` +
		`"canonicalization_version":1,"span_hash":"","projection_generation":1,"protected_text":""}}` +
		`{"kind":"job_state","value":{"job_id":"job:","idempotency_key":"","target_revision":"","target_watermark":,` +
		`"target_generation":,"kind":"","algorithm_revision":"","model_id":null,"priority":0,"state":"succeeded","queued","leased","failed",` +
		`"attempt":1,"backoff_until_us":null,"config_hash":"","budget":{"max_items":,"max_bytes":,"max_input_tokens":null,` +
		`"max_output_tokens":null,"max_calls":null,"max_wall_time_ms":},"terminal":{"outcome":"succeeded","reason":"completed","result_ref":""},` +
		`"lease_until_us":null}}`,
)

// LegacyPayloadDecoder decodes Rust v1 SQLite TEXT and tagged zstd BLOB payload_json columns.
type LegacyPayloadDecoder struct {
	plain  *zstd.Decoder
	dictV1 *zstd.Decoder
}

// NewLegacyPayloadDecoder initializes both plain and raw-dictionary (SCHEMA_DICT_V1) zstd decoders.
func NewLegacyPayloadDecoder() (*LegacyPayloadDecoder, error) {
	sum := sha256.Sum256(SchemaDictV1)
	if hex.EncodeToString(sum[:]) != SchemaDictV1SHA256 {
		return nil, fmt.Errorf("%w: embedded SCHEMA_DICT_V1 checksum mismatch", ErrCorruptPayload)
	}
	plainDec, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(64<<20))
	if err != nil {
		return nil, fmt.Errorf("migrate: init plain zstd decoder: %w", err)
	}
	// CRITICAL: SchemaDictV1 is a raw content dictionary (no 0xEC30A437 magic, dictID=0).
	// zstd.WithDecoderDictRaw(0, SchemaDictV1) is mandatory; WithDecoderDicts() rejects raw dicts.
	dictDec, err := zstd.NewReader(nil,
		zstd.WithDecoderDictRaw(0, SchemaDictV1),
		zstd.WithDecoderMaxMemory(64<<20),
	)
	if err != nil {
		plainDec.Close()
		return nil, fmt.Errorf("migrate: init dict-v1 zstd decoder: %w", err)
	}
	return &LegacyPayloadDecoder{
		plain:  plainDec,
		dictV1: dictDec,
	}, nil
}

// Close releases underlying zstd decoder resources.
func (d *LegacyPayloadDecoder) Close() {
	if d == nil {
		return
	}
	if d.plain != nil {
		d.plain.Close()
		d.plain = nil
	}
	if d.dictV1 != nil {
		d.dictV1.Close()
		d.dictV1 = nil
	}
}

// Decode decodes a legacy SQLite payload_json column value dispatched strictly on SQLite typeof(payload_json).
// Callers MUST query `typeof(payload_json), payload_json` so short SQLite TEXT values are never
// misclassified as tagged binary BLOBs.
func (d *LegacyPayloadDecoder) Decode(sqlType string, raw []byte) ([]byte, error) {
	if d == nil || d.plain == nil || d.dictV1 == nil {
		return nil, fmt.Errorf("%w: decoder closed", ErrCorruptPayload)
	}
	switch sqlType {
	case "null":
		return nil, nil
	case "text":
		if !utf8.Valid(raw) {
			return nil, fmt.Errorf("%w: invalid utf-8 in text payload", ErrCorruptPayload)
		}
		out := make([]byte, len(raw))
		copy(out, raw)
		return out, nil
	case "blob":
		return d.DecodeBlob(raw)
	default:
		return nil, fmt.Errorf("%w: unexpected sqlite typeof=%q", ErrCorruptPayload, sqlType)
	}
}

// DecodeBlob decodes a tagged binary legacy payload BLOB: [tag:1][raw_len_le:4][zstd_frame...].
func (d *LegacyPayloadDecoder) DecodeBlob(raw []byte) ([]byte, error) {
	if d == nil || d.plain == nil || d.dictV1 == nil {
		return nil, fmt.Errorf("%w: decoder closed", ErrCorruptPayload)
	}
	if len(raw) < PayloadHeaderLen {
		return nil, fmt.Errorf("%w: blob shorter than %d-byte header", ErrCorruptPayload, PayloadHeaderLen)
	}
	tag := raw[0]
	rawLen := binary.LittleEndian.Uint32(raw[1:5])
	if rawLen > MaxDecompressedBytes {
		return nil, fmt.Errorf("%w: declared length %d exceeds %d byte limit", ErrCorruptPayload, rawLen, MaxDecompressedBytes)
	}
	frame := raw[PayloadHeaderLen:]
	var (
		out []byte
		err error
	)
	switch tag {
	case TagZstdPlain:
		out, err = d.plain.DecodeAll(frame, make([]byte, 0, rawLen))
	case TagZstdDictV1:
		out, err = d.dictV1.DecodeAll(frame, make([]byte, 0, rawLen))
	default:
		return nil, fmt.Errorf("%w: unknown codec tag 0x%02x", ErrCorruptPayload, tag)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: zstd decode failed (tag=0x%02x): %v", ErrCorruptPayload, tag, err)
	}
	if uint32(len(out)) != rawLen {
		return nil, fmt.Errorf("%w: decoded length %d != declared %d", ErrCorruptPayload, len(out), rawLen)
	}
	if !utf8.Valid(out) {
		return nil, fmt.Errorf("%w: decoded payload is not valid utf-8", ErrCorruptPayload)
	}
	return out, nil
}

// DecodeSeqBlob decodes a legacy 8-byte big-endian BLOB sequence into a non-negative int64.
func DecodeSeqBlob(b []byte) (int64, error) {
	if len(b) != 8 {
		return 0, fmt.Errorf("%w: expected 8 bytes, got %d", ErrCorruptSeq, len(b))
	}
	u := binary.BigEndian.Uint64(b)
	if u > math.MaxInt64 {
		return 0, fmt.Errorf("%w: value %d exceeds int64 max", ErrSeqOverflow, u)
	}
	return int64(u), nil
}

// EncodeSeqBlob encodes a uint64 sequence as an 8-byte big-endian BLOB (matching legacy SQLite).
func EncodeSeqBlob(seq uint64) [8]byte {
	var out [8]byte
	binary.BigEndian.PutUint64(out[:], seq)
	return out
}

// EncodePayloadBlob encodes UTF-8 bytes into a tagged legacy zstd BLOB (TagZstdPlain or TagZstdDictV1).
func EncodePayloadBlob(tag byte, raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, fmt.Errorf("%w: non-utf8 input", ErrCorruptPayload)
	}
	if uint64(len(raw)) > uint64(MaxDecompressedBytes) {
		return nil, fmt.Errorf("%w: input exceeds %d byte limit", ErrCorruptPayload, MaxDecompressedBytes)
	}
	var (
		enc *zstd.Encoder
		err error
	)
	switch tag {
	case TagZstdPlain:
		enc, err = zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	case TagZstdDictV1:
		enc, err = zstd.NewWriter(nil,
			zstd.WithEncoderLevel(zstd.SpeedDefault),
			zstd.WithEncoderDictRaw(0, SchemaDictV1),
		)
	default:
		return nil, fmt.Errorf("%w: unsupported tag 0x%02x", ErrCorruptPayload, tag)
	}
	if err != nil {
		return nil, err
	}
	defer enc.Close()

	frame := enc.EncodeAll(raw, nil)
	out := make([]byte, PayloadHeaderLen+len(frame))
	out[0] = tag
	binary.LittleEndian.PutUint32(out[1:5], uint32(len(raw)))
	copy(out[PayloadHeaderLen:], frame)
	return out, nil
}
