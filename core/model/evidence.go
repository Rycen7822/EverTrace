package model

import (
	"encoding/hex"
	"fmt"

	"evertrace/core/canonical"
	"evertrace/core/codec"
)

const (
	MaxSourceIdentityBytes  = 256
	MaxEvidenceSurfaceBytes = 16 * 1024
)

type SourceRole string

const (
	SourceRoleUser      SourceRole = "user"
	SourceRoleAssistant SourceRole = "assistant"
	SourceRoleTool      SourceRole = "tool"
	SourceRoleHost      SourceRole = "host"
	SourceRoleImported  SourceRole = "imported"
)

type ObservationRole string

const (
	ObservationRoleIntent     ObservationRole = "intent"
	ObservationRoleResult     ObservationRole = "result"
	ObservationRoleMessage    ObservationRole = "message"
	ObservationRoleLifecycle  ObservationRole = "lifecycle"
	ObservationRoleStateProbe ObservationRole = "state_probe"
	ObservationRoleArtifact   ObservationRole = "artifact"
	ObservationRoleOther      ObservationRole = "other"
)

type EvidenceSourceKind string

const (
	EvidenceSourceCodexHook         EvidenceSourceKind = "codex_hook"
	EvidenceSourceCodexSessionJSONL EvidenceSourceKind = "codex_session_jsonl"
	EvidenceSourcePiHook            EvidenceSourceKind = "pi_hook"
	EvidenceSourcePiSessionJSONL    EvidenceSourceKind = "pi_session_jsonl"
	EvidenceSourceAgyHook           EvidenceSourceKind = "agy_hook"
	EvidenceSourceAgySessionJSONL   EvidenceSourceKind = "agy_session_jsonl"
	EvidenceSourceOther             EvidenceSourceKind = "other"
)

func (k EvidenceSourceKind) IsHostHook() bool {
	return k == EvidenceSourceCodexHook || k == EvidenceSourcePiHook || k == EvidenceSourceAgyHook
}

func (k EvidenceSourceKind) HookIdentityDomain() string {
	switch k {
	case EvidenceSourceCodexHook:
		return "native-hook-delivery-v1"
	case EvidenceSourcePiHook:
		return "pi-hook-delivery-v1"
	case EvidenceSourceAgyHook:
		return "agy-hook-delivery-v1"
	default:
		return ""
	}
}

type ContentTrust string

const (
	ContentTrustUserStatement          ContentTrust = "user_statement"
	ContentTrustObserved               ContentTrust = "observed"
	ContentTrustAgentClaim             ContentTrust = "agent_claim"
	ContentTrustImportedClaim          ContentTrust = "imported_claim"
	ContentTrustUntrustedSourceContent ContentTrust = "untrusted_source_content"
)

type InstructionAuthority string

const InstructionAuthorityNone InstructionAuthority = "none"

type CaptureCompleteness string

const (
	CaptureCompletenessComplete CaptureCompleteness = "complete"
	CaptureCompletenessPartial  CaptureCompleteness = "partial"
	CaptureCompletenessOpaque   CaptureCompleteness = "opaque"
)

type ProtectedPresentationKind string

const (
	PresentationInline      ProtectedPresentationKind = "inline"
	PresentationPreview     ProtectedPresentationKind = "preview"
	PresentationUnavailable ProtectedPresentationKind = "unavailable"
)

type ProtectedPresentation struct {
	Kind   ProtectedPresentationKind `json:"kind"`
	Text   string                    `json:"text,omitempty"`
	Reason string                    `json:"reason,omitempty"`
}

func (p ProtectedPresentation) MarshalJSON() ([]byte, error) {
	switch p.Kind {
	case PresentationInline, PresentationPreview:
		return codec.MarshalCanonical(struct {
			Kind ProtectedPresentationKind `json:"kind"`
			Text string                    `json:"text"`
		}{Kind: p.Kind, Text: p.Text})
	case PresentationUnavailable:
		return codec.MarshalCanonical(struct {
			Kind   ProtectedPresentationKind `json:"kind"`
			Reason string                    `json:"reason"`
		}{Kind: p.Kind, Reason: p.Reason})
	default:
		return nil, NewError(ErrorInvalidInput, "invalid protected presentation kind")
	}
}

func (p *ProtectedPresentation) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "kind")
	if err != nil {
		return err
	}
	switch ProtectedPresentationKind(tag) {
	case PresentationInline, PresentationPreview:
		var v struct {
			Kind ProtectedPresentationKind `json:"kind"`
			Text string                    `json:"text"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*p = ProtectedPresentation{Kind: v.Kind, Text: v.Text}
		return nil
	case PresentationUnavailable:
		var v struct {
			Kind   ProtectedPresentationKind `json:"kind"`
			Reason string                    `json:"reason"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		if v.Reason != "non_text" {
			return NewError(ErrorInvalidInput, "invalid unavailable reason")
		}
		*p = ProtectedPresentation{Kind: v.Kind, Reason: v.Reason}
		return nil
	default:
		return fmt.Errorf("%w: kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
}

func deriveSourceIdentityDigest(schemaTag, instanceID, revision, recordIdentity string) ([32]byte, error) {
	if !validBoundedText(instanceID, MaxSourceIdentityBytes) ||
		!validBoundedText(revision, MaxSourceIdentityBytes) ||
		!validBoundedText(recordIdentity, MaxSourceIdentityBytes) {
		return [32]byte{}, NewError(ErrorInvalidInput, "invalid source identity component")
	}
	return canonical.SHA256(schemaTag, 1, canonical.Seq(
		canonical.String(instanceID),
		canonical.String(revision),
		canonical.String(recordIdentity),
	))
}

func DeriveSourceObservationID(instanceID, revision, recordIdentity string) (SourceObservationID, error) {
	d, err := deriveSourceIdentityDigest("source_observation_id", instanceID, revision, recordIdentity)
	if err != nil {
		return "", err
	}
	return SourceObservationIDFromDigest(d), nil
}

func DeriveSourceReceiptID(instanceID, revision, recordIdentity string) (SourceReceiptID, error) {
	d, err := deriveSourceIdentityDigest("source_receipt_id", instanceID, revision, recordIdentity)
	if err != nil {
		return "", err
	}
	return SourceReceiptIDFromDigest(d), nil
}

func DeriveEvidenceSpanHash(obsID SourceObservationID, canonicalizationVersion uint32, protectedText string) ([32]byte, error) {
	if err := obsID.Validate(); err != nil {
		return [32]byte{}, err
	}
	if canonicalizationVersion == 0 || len(protectedText) == 0 || len(protectedText) > MaxEvidenceSurfaceBytes {
		return [32]byte{}, NewError(ErrorInvalidInput, "invalid evidence surface span input")
	}
	return canonical.SHA256("evidence_surface_span", 1, canonical.Map(
		canonical.Entry("source_observation_revision_ref", canonical.String(obsID.String())),
		canonical.Entry("canonicalization_version", canonical.Uint64(uint64(canonicalizationVersion))),
		canonical.Entry("protected_text", canonical.String(protectedText)),
	))
}

type SourcePayloadFingerprint struct {
	hasher *canonical.BytesHasher
}

func NewSourcePayloadFingerprint(canonicalizationVersion uint32, protectedLength uint64, secretDigest *[32]byte) (*SourcePayloadFingerprint, error) {
	if canonicalizationVersion == 0 || protectedLength == 0 {
		return nil, NewError(ErrorInvalidInput, "invalid source payload fingerprint parameters")
	}
	secretVal := canonical.Null()
	if secretDigest != nil {
		secretVal = canonical.Bytes(secretDigest[:])
	}
	h, err := canonical.NewBytesHasher("source_payload_fingerprint", 1, []canonical.MapEntry{
		canonical.Entry("canonicalization_version", canonical.Uint64(uint64(canonicalizationVersion))),
		canonical.Entry("protected_payload", canonical.Bytes(nil)),
		canonical.Entry("protected_secret_digest", secretVal),
	}, "protected_payload", protectedLength)
	if err != nil {
		return nil, err
	}
	return &SourcePayloadFingerprint{hasher: h}, nil
}

func (f *SourcePayloadFingerprint) Update(p []byte) error     { return f.hasher.Update(p) }
func (f *SourcePayloadFingerprint) Finish() ([32]byte, error) { return f.hasher.Finish() }

func DerivePayloadFingerprint(canonicalizationVersion uint32, protectedPayload []byte, secretDigest *[32]byte) ([32]byte, error) {
	fp, err := NewSourcePayloadFingerprint(canonicalizationVersion, uint64(len(protectedPayload)), secretDigest)
	if err != nil {
		return [32]byte{}, err
	}
	if err := fp.Update(protectedPayload); err != nil {
		return [32]byte{}, err
	}
	return fp.Finish()
}

type EvidenceSurface struct {
	SourceObservationRef    SourceObservationID  `json:"source_observation_revision_ref"`
	CanonicalizationVersion uint32               `json:"canonicalization_version"`
	ProjectionGeneration    uint64               `json:"projection_generation"`
	ContentTrust            ContentTrust         `json:"content_trust"`
	InstructionAuthority    InstructionAuthority `json:"instruction_authority"`
	SourceSequence          uint64               `json:"source_sequence"`
	CaptureCompleteness     CaptureCompleteness  `json:"capture_completeness"`
	EventTimeUS             int64                `json:"event_time_us"`
	RecordedAtUS            int64                `json:"recorded_at_us"`
	SpanHash                string               `json:"span_hash"`
	ProtectedText           string               `json:"protected_text"`
}

func (e EvidenceSurface) Validate() error {
	if err := e.SourceObservationRef.Validate(); err != nil {
		return err
	}
	if e.InstructionAuthority != InstructionAuthorityNone ||
		e.EventTimeUS < 0 || e.RecordedAtUS < 0 ||
		e.CanonicalizationVersion == 0 || e.ProjectionGeneration == 0 ||
		len(e.ProtectedText) == 0 || len(e.ProtectedText) > MaxEvidenceSurfaceBytes ||
		!codec.IsLowerHex(e.SpanHash, 64) {
		return NewError(ErrorInvalidInput, "invalid evidence surface")
	}
	expected, err := DeriveEvidenceSpanHash(e.SourceObservationRef, e.CanonicalizationVersion, e.ProtectedText)
	if err != nil {
		return err
	}
	if e.SpanHash != hex.EncodeToString(expected[:]) {
		return NewError(ErrorInvalidInput, "evidence surface span_hash mismatch")
	}
	return nil
}
