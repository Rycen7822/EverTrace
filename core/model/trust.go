package model

import (
	"math"
	"strings"

	"evertrace/core/codec"
)

type TrustState string

const (
	TrustTrusted   TrustState = "trusted"
	TrustUntrusted TrustState = "untrusted"
	TrustUnknown   TrustState = "unknown"
)

func (t TrustState) Valid() bool {
	return t == TrustTrusted || t == TrustUntrusted || t == TrustUnknown
}

func (t *TrustState) UnmarshalText(b []byte) error {
	v := TrustState(b)
	if !v.Valid() {
		return NewError(ErrorInvalidInput, "invalid trust state")
	}
	*t = v
	return nil
}

type TrustEvidence struct {
	State                   TrustState `json:"state"`
	CanonicalRepositoryPath string     `json:"canonical_repository_path,omitempty"`
	HostKind                string     `json:"host_kind,omitempty"`
	PolicySourceKind        string     `json:"policy_source_kind,omitempty"`
	SourceRevision          string     `json:"source_revision,omitempty"`
	ContentDigest           string     `json:"content_digest,omitempty"`
	EvidenceRefs            []string   `json:"evidence_refs,omitempty"`
}

func (e TrustEvidence) Validate() error {
	if !e.State.Valid() {
		return NewError(ErrorInvalidInput, "invalid trust state")
	}
	if e.CanonicalRepositoryPath != "" {
		if len(e.CanonicalRepositoryPath) > 4096 || codec.HasControlRune(e.CanonicalRepositoryPath) ||
			!strings.HasPrefix(e.CanonicalRepositoryPath, "/") {
			return NewError(ErrorInvalidInput, "invalid canonical repository path")
		}
	}
	if e.ContentDigest != "" && !codec.IsLowerHex(e.ContentDigest, 64) {
		return NewError(ErrorInvalidInput, "invalid trust content digest")
	}
	seen := make(map[string]struct{}, len(e.EvidenceRefs))
	for _, ref := range e.EvidenceRefs {
		if ref == "" || len(ref) > 512 || codec.HasControlRune(ref) {
			return NewError(ErrorInvalidInput, "invalid trust evidence ref")
		}
		if _, dup := seen[ref]; dup {
			return NewError(ErrorInvalidInput, "duplicate trust evidence ref")
		}
		seen[ref] = struct{}{}
	}
	return nil
}

type EventTimeProvenanceKind string

const (
	EventTimeSourceTimestamp    EventTimeProvenanceKind = "source_timestamp"
	EventTimeRecordedAtFallback EventTimeProvenanceKind = "recorded_at_fallback"
)

func (k *EventTimeProvenanceKind) UnmarshalText(b []byte) error {
	v := EventTimeProvenanceKind(b)
	if v != EventTimeSourceTimestamp && v != EventTimeRecordedAtFallback {
		return NewError(ErrorInvalidInput, "invalid event_time_provenance kind")
	}
	*k = v
	return nil
}

type EventTimeProvenance struct {
	Kind             EventTimeProvenanceKind `json:"kind"`
	UTCOffsetSeconds int32                   `json:"utc_offset_seconds,omitempty"`
	PrecisionUS      uint32                  `json:"precision_us,omitempty"`
	UncertaintyUS    *uint64                 `json:"uncertainty_us,omitempty"`
}

func IsValidPrecisionUS(precisionUS uint32) bool {
	switch precisionUS {
	case 1, 10, 100, 1_000, 10_000, 100_000, 1_000_000:
		return true
	default:
		return false
	}
}

func (p EventTimeProvenance) Validate(eventTimeUS, recordedAtUS int64) error {
	if eventTimeUS < 0 || recordedAtUS < 0 {
		return NewError(ErrorInvalidInput, "timestamps must be non-negative microseconds")
	}
	switch p.Kind {
	case EventTimeSourceTimestamp:
		if p.UTCOffsetSeconds < -86_340 || p.UTCOffsetSeconds > 86_340 || p.UTCOffsetSeconds%60 != 0 {
			return NewError(ErrorInvalidInput, "invalid utc_offset_seconds")
		}
		if !IsValidPrecisionUS(p.PrecisionUS) {
			return NewError(ErrorInvalidInput, "invalid precision_us")
		}
		if eventTimeUS%int64(p.PrecisionUS) != 0 {
			return NewError(ErrorInvalidInput, "event_time_us does not align with precision_us")
		}
		if p.UncertaintyUS != nil && *p.UncertaintyUS > math.MaxInt64 {
			return NewError(ErrorInvalidInput, "uncertainty_us exceeds i64 max")
		}
		return nil
	case EventTimeRecordedAtFallback:
		if eventTimeUS != recordedAtUS {
			return NewError(ErrorInvalidInput, "recorded_at_fallback requires event_time_us == recorded_at_us")
		}
		return nil
	default:
		return NewError(ErrorInvalidInput, "invalid event_time_provenance kind")
	}
}

func ValidateTimestampPair(eventTimeUS, recordedAtUS int64, prov *EventTimeProvenance) error {
	if eventTimeUS < 0 || recordedAtUS < 0 {
		return NewError(ErrorInvalidInput, "timestamps must be non-negative microseconds")
	}
	if prov != nil {
		return prov.Validate(eventTimeUS, recordedAtUS)
	}
	if eventTimeUS > recordedAtUS {
		return NewError(ErrorInvalidInput, "event_time_us exceeds recorded_at_us without provenance")
	}
	return nil
}
