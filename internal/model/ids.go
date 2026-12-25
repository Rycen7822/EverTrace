package model

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

var (
	ErrMissingIDSeparator = errors.New("model: object ID is missing its family separator")
	ErrEmptyIDPayload     = errors.New("model: object ID has an empty payload")
	ErrWrongIDFamily      = errors.New("model: object ID has the wrong family")
	ErrUnknownIDFamily    = errors.New("model: object ID has an unknown family")
	ErrInvalidUUID        = errors.New("model: object ID UUID payload is invalid")
	ErrWrongUUIDVersion   = errors.New("model: object ID UUID payload is not version 7")
	ErrWrongUUIDVariant   = errors.New("model: object ID UUID payload does not use RFC4122/RFC9562 variant")
	ErrNonCanonicalUUID   = errors.New("model: object ID UUID payload is not canonical lowercase hyphenated form")
	ErrInvalidDigestID    = errors.New("model: object ID digest payload is not lowercase 64-hex")
	ErrInvalidComposite   = errors.New("model: invalid composite reference")
)

// ValidateUUIDv7 enforces strict version 7 + RFC 4122/9562 variant on a parsed UUID.
func ValidateUUIDv7(u uuid.UUID) error {
	if u.Version() != 7 {
		return ErrWrongUUIDVersion
	}
	if (u[8] & 0xc0) != 0x80 {
		return ErrWrongUUIDVariant
	}
	return nil
}

// ParseUUIDv7 parses a canonical 36-char lowercase hyphenated RFC 9562 UUIDv7.
func ParseUUIDv7(payload string) (uuid.UUID, error) {
	if len(payload) != 36 {
		// Distinguish completely invalid UUIDs vs non-canonical formats where helpful.
		u, err := uuid.Parse(payload)
		if err != nil {
			return uuid.Nil, ErrInvalidUUID
		}
		if err := ValidateUUIDv7(u); err != nil {
			return uuid.Nil, err
		}
		return uuid.Nil, ErrNonCanonicalUUID
	}
	u, err := uuid.Parse(payload)
	if err != nil {
		return uuid.Nil, ErrInvalidUUID
	}
	if err := ValidateUUIDv7(u); err != nil {
		return uuid.Nil, err
	}
	if u.String() != payload {
		return uuid.Nil, ErrNonCanonicalUUID
	}
	return u, nil
}

func newUUIDv7String() string {
	u, err := uuid.NewV7()
	if err != nil {
		panic("model: uuid.NewV7 failed: " + err.Error())
	}
	return u.String()
}

func splitIDFamily(value, expected string) (string, error) {
	family, payload, ok := strings.Cut(value, ":")
	if !ok {
		return "", ErrMissingIDSeparator
	}
	if family != expected {
		return "", ErrWrongIDFamily
	}
	if payload == "" {
		return "", ErrEmptyIDPayload
	}
	return payload, nil
}

func parsePrefixedUUIDv7(value, prefix string) (string, error) {
	payload, err := splitIDFamily(value, prefix)
	if err != nil {
		return "", err
	}
	if _, err := ParseUUIDv7(payload); err != nil {
		return "", err
	}
	return value, nil
}

func formatPrefixedUUIDv7(prefix string, u uuid.UUID) (string, error) {
	if err := ValidateUUIDv7(u); err != nil {
		return "", err
	}
	return prefix + ":" + u.String(), nil
}

func isLowerHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func parseDigest64(payload string) ([32]byte, error) {
	var out [32]byte
	if !isLowerHex64(payload) {
		return out, ErrInvalidDigestID
	}
	if _, err := hex.Decode(out[:], []byte(payload)); err != nil {
		return out, ErrInvalidDigestID
	}
	return out, nil
}

func parsePrefixedDigest(value, prefix string) (string, error) {
	payload, err := splitIDFamily(value, prefix)
	if err != nil {
		return "", err
	}
	if !isLowerHex64(payload) {
		return "", ErrInvalidDigestID
	}
	return value, nil
}

func formatPrefixedDigest(prefix string, digest [32]byte) string {
	return prefix + ":" + hex.EncodeToString(digest[:])
}

func marshalValidatedString(val string, validate func() error) ([]byte, error) {
	if err := validate(); err != nil {
		return nil, err
	}
	return []byte(val), nil
}

// --- 33 Prefixed UUIDv7 ID Families ---

type (
	CaptureReceiptID            string // cap:
	CaptureOutageIntervalID     string // outage:
	OperationID                 string // op:
	ScopeEffectID               string // se:
	WorkBindingRevisionID       string // wb:
	ProcedureUsageID            string // puse:
	ProcedureNegativeEvidenceID string // pneg:
	SemanticDigestID            string // sdig:
	SemanticDerivationRunID     string // srun:
	RepositoryID                string // repo:
	WorktreeID                  string // wt:
	WorktreeSnapshotID          string // wts:
	WorktreeTransitionID        string // wtt:
	IntegrationEventID          string // int:
	RecoveryCaptureRequestID    string // recreq:
	RecoveryBundleID            string // rec:
	RecoveryApplicationID       string // recapp:
	TaskID                      string // task:
	WorkstreamID                string // ws:
	ExecutionLaneID             string // lane:
	WorkEpisodeID               string // ep:
	OperationBurstID            string // burst:
	AttemptID                   string // att:
	CompetingAttemptGroupID     string // cmp:
	ResultEvidenceID            string // result:
	AtomID                      string // atom: (NEVER mem:)
	ProcedureID                 string // proc:
	RevisionProposalID          string // proposal:
	CoreMembershipID            string // coremem:
	WorkArtifactID              string // art:
	DuplicateGroupID            string // dup:
	RecallNeedID                string // need:
	PresentationAttemptID       string // present:
)

// --- 7 Prefixed 64-Hex SHA-256 ID Families ---

type (
	SourceObservationID string // obs:
	HostOccurrenceID    string // occ:
	SourceReceiptID     string // src:
	WikiProjectionID    string // wiki:
	CoreProjectionID    string // core:
	ScenarioID          string // scenario:
	CasID               string // cas:
)

// --- 4 Bare UUIDv7 ID Families ---

type (
	CommandID  string
	JobID      string
	RequestID  string
	RevisionID string
)

// Constructors, parsers, validators, and TextMarshaler/TextUnmarshaler for all 44 ID families.

func NewCaptureReceiptID() CaptureReceiptID { return CaptureReceiptID("cap:" + newUUIDv7String()) }
func ParseCaptureReceiptID(s string) (CaptureReceiptID, error) {
	v, err := parsePrefixedUUIDv7(s, "cap")
	return CaptureReceiptID(v), err
}
func CaptureReceiptIDFromUUID(u uuid.UUID) (CaptureReceiptID, error) {
	v, err := formatPrefixedUUIDv7("cap", u)
	return CaptureReceiptID(v), err
}
func (id CaptureReceiptID) Validate() error { _, err := ParseCaptureReceiptID(string(id)); return err }
func (id CaptureReceiptID) String() string  { return string(id) }
func (id CaptureReceiptID) Family() string  { return "cap" }
func (id CaptureReceiptID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *CaptureReceiptID) UnmarshalText(b []byte) error {
	v, err := ParseCaptureReceiptID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewCaptureOutageIntervalID() CaptureOutageIntervalID {
	return CaptureOutageIntervalID("outage:" + newUUIDv7String())
}
func ParseCaptureOutageIntervalID(s string) (CaptureOutageIntervalID, error) {
	v, err := parsePrefixedUUIDv7(s, "outage")
	return CaptureOutageIntervalID(v), err
}
func CaptureOutageIntervalIDFromUUID(u uuid.UUID) (CaptureOutageIntervalID, error) {
	v, err := formatPrefixedUUIDv7("outage", u)
	return CaptureOutageIntervalID(v), err
}
func (id CaptureOutageIntervalID) Validate() error {
	_, err := ParseCaptureOutageIntervalID(string(id))
	return err
}
func (id CaptureOutageIntervalID) String() string { return string(id) }
func (id CaptureOutageIntervalID) Family() string { return "outage" }
func (id CaptureOutageIntervalID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *CaptureOutageIntervalID) UnmarshalText(b []byte) error {
	v, err := ParseCaptureOutageIntervalID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewOperationID() OperationID { return OperationID("op:" + newUUIDv7String()) }
func ParseOperationID(s string) (OperationID, error) {
	v, err := parsePrefixedUUIDv7(s, "op")
	return OperationID(v), err
}
func OperationIDFromUUID(u uuid.UUID) (OperationID, error) {
	v, err := formatPrefixedUUIDv7("op", u)
	return OperationID(v), err
}
func (id OperationID) Validate() error { _, err := ParseOperationID(string(id)); return err }
func (id OperationID) String() string  { return string(id) }
func (id OperationID) Family() string  { return "op" }
func (id OperationID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *OperationID) UnmarshalText(b []byte) error {
	v, err := ParseOperationID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewScopeEffectID() ScopeEffectID { return ScopeEffectID("se:" + newUUIDv7String()) }
func ParseScopeEffectID(s string) (ScopeEffectID, error) {
	v, err := parsePrefixedUUIDv7(s, "se")
	return ScopeEffectID(v), err
}
func ScopeEffectIDFromUUID(u uuid.UUID) (ScopeEffectID, error) {
	v, err := formatPrefixedUUIDv7("se", u)
	return ScopeEffectID(v), err
}
func (id ScopeEffectID) Validate() error { _, err := ParseScopeEffectID(string(id)); return err }
func (id ScopeEffectID) String() string  { return string(id) }
func (id ScopeEffectID) Family() string  { return "se" }
func (id ScopeEffectID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *ScopeEffectID) UnmarshalText(b []byte) error {
	v, err := ParseScopeEffectID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewWorkBindingRevisionID() WorkBindingRevisionID {
	return WorkBindingRevisionID("wb:" + newUUIDv7String())
}
func ParseWorkBindingRevisionID(s string) (WorkBindingRevisionID, error) {
	v, err := parsePrefixedUUIDv7(s, "wb")
	return WorkBindingRevisionID(v), err
}
func WorkBindingRevisionIDFromUUID(u uuid.UUID) (WorkBindingRevisionID, error) {
	v, err := formatPrefixedUUIDv7("wb", u)
	return WorkBindingRevisionID(v), err
}
func (id WorkBindingRevisionID) Validate() error {
	_, err := ParseWorkBindingRevisionID(string(id))
	return err
}
func (id WorkBindingRevisionID) String() string { return string(id) }
func (id WorkBindingRevisionID) Family() string { return "wb" }
func (id WorkBindingRevisionID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *WorkBindingRevisionID) UnmarshalText(b []byte) error {
	v, err := ParseWorkBindingRevisionID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewProcedureUsageID() ProcedureUsageID { return ProcedureUsageID("puse:" + newUUIDv7String()) }
func ParseProcedureUsageID(s string) (ProcedureUsageID, error) {
	v, err := parsePrefixedUUIDv7(s, "puse")
	return ProcedureUsageID(v), err
}
func ProcedureUsageIDFromUUID(u uuid.UUID) (ProcedureUsageID, error) {
	v, err := formatPrefixedUUIDv7("puse", u)
	return ProcedureUsageID(v), err
}
func (id ProcedureUsageID) Validate() error { _, err := ParseProcedureUsageID(string(id)); return err }
func (id ProcedureUsageID) String() string  { return string(id) }
func (id ProcedureUsageID) Family() string  { return "puse" }
func (id ProcedureUsageID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *ProcedureUsageID) UnmarshalText(b []byte) error {
	v, err := ParseProcedureUsageID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewProcedureNegativeEvidenceID() ProcedureNegativeEvidenceID {
	return ProcedureNegativeEvidenceID("pneg:" + newUUIDv7String())
}
func ParseProcedureNegativeEvidenceID(s string) (ProcedureNegativeEvidenceID, error) {
	v, err := parsePrefixedUUIDv7(s, "pneg")
	return ProcedureNegativeEvidenceID(v), err
}
func ProcedureNegativeEvidenceIDFromUUID(u uuid.UUID) (ProcedureNegativeEvidenceID, error) {
	v, err := formatPrefixedUUIDv7("pneg", u)
	return ProcedureNegativeEvidenceID(v), err
}
func (id ProcedureNegativeEvidenceID) Validate() error {
	_, err := ParseProcedureNegativeEvidenceID(string(id))
	return err
}
func (id ProcedureNegativeEvidenceID) String() string { return string(id) }
func (id ProcedureNegativeEvidenceID) Family() string { return "pneg" }
func (id ProcedureNegativeEvidenceID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *ProcedureNegativeEvidenceID) UnmarshalText(b []byte) error {
	v, err := ParseProcedureNegativeEvidenceID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewSemanticDigestID() SemanticDigestID { return SemanticDigestID("sdig:" + newUUIDv7String()) }
func ParseSemanticDigestID(s string) (SemanticDigestID, error) {
	v, err := parsePrefixedUUIDv7(s, "sdig")
	return SemanticDigestID(v), err
}
func SemanticDigestIDFromUUID(u uuid.UUID) (SemanticDigestID, error) {
	v, err := formatPrefixedUUIDv7("sdig", u)
	return SemanticDigestID(v), err
}
func (id SemanticDigestID) Validate() error { _, err := ParseSemanticDigestID(string(id)); return err }
func (id SemanticDigestID) String() string  { return string(id) }
func (id SemanticDigestID) Family() string  { return "sdig" }
func (id SemanticDigestID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *SemanticDigestID) UnmarshalText(b []byte) error {
	v, err := ParseSemanticDigestID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewSemanticDerivationRunID() SemanticDerivationRunID {
	return SemanticDerivationRunID("srun:" + newUUIDv7String())
}
func ParseSemanticDerivationRunID(s string) (SemanticDerivationRunID, error) {
	v, err := parsePrefixedUUIDv7(s, "srun")
	return SemanticDerivationRunID(v), err
}
func SemanticDerivationRunIDFromUUID(u uuid.UUID) (SemanticDerivationRunID, error) {
	v, err := formatPrefixedUUIDv7("srun", u)
	return SemanticDerivationRunID(v), err
}
func (id SemanticDerivationRunID) Validate() error {
	_, err := ParseSemanticDerivationRunID(string(id))
	return err
}
func (id SemanticDerivationRunID) String() string { return string(id) }
func (id SemanticDerivationRunID) Family() string { return "srun" }
func (id SemanticDerivationRunID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *SemanticDerivationRunID) UnmarshalText(b []byte) error {
	v, err := ParseSemanticDerivationRunID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewRepositoryID() RepositoryID { return RepositoryID("repo:" + newUUIDv7String()) }
func ParseRepositoryID(s string) (RepositoryID, error) {
	v, err := parsePrefixedUUIDv7(s, "repo")
	return RepositoryID(v), err
}
func RepositoryIDFromUUID(u uuid.UUID) (RepositoryID, error) {
	v, err := formatPrefixedUUIDv7("repo", u)
	return RepositoryID(v), err
}
func (id RepositoryID) Validate() error { _, err := ParseRepositoryID(string(id)); return err }
func (id RepositoryID) String() string  { return string(id) }
func (id RepositoryID) Family() string  { return "repo" }
func (id RepositoryID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *RepositoryID) UnmarshalText(b []byte) error {
	v, err := ParseRepositoryID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewWorktreeID() WorktreeID { return WorktreeID("wt:" + newUUIDv7String()) }
func ParseWorktreeID(s string) (WorktreeID, error) {
	v, err := parsePrefixedUUIDv7(s, "wt")
	return WorktreeID(v), err
}
func WorktreeIDFromUUID(u uuid.UUID) (WorktreeID, error) {
	v, err := formatPrefixedUUIDv7("wt", u)
	return WorktreeID(v), err
}
func (id WorktreeID) Validate() error { _, err := ParseWorktreeID(string(id)); return err }
func (id WorktreeID) String() string  { return string(id) }
func (id WorktreeID) Family() string  { return "wt" }
func (id WorktreeID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *WorktreeID) UnmarshalText(b []byte) error {
	v, err := ParseWorktreeID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewWorktreeSnapshotID() WorktreeSnapshotID {
	return WorktreeSnapshotID("wts:" + newUUIDv7String())
}
func ParseWorktreeSnapshotID(s string) (WorktreeSnapshotID, error) {
	v, err := parsePrefixedUUIDv7(s, "wts")
	return WorktreeSnapshotID(v), err
}
func WorktreeSnapshotIDFromUUID(u uuid.UUID) (WorktreeSnapshotID, error) {
	v, err := formatPrefixedUUIDv7("wts", u)
	return WorktreeSnapshotID(v), err
}
func (id WorktreeSnapshotID) Validate() error {
	_, err := ParseWorktreeSnapshotID(string(id))
	return err
}
func (id WorktreeSnapshotID) String() string { return string(id) }
func (id WorktreeSnapshotID) Family() string { return "wts" }
func (id WorktreeSnapshotID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *WorktreeSnapshotID) UnmarshalText(b []byte) error {
	v, err := ParseWorktreeSnapshotID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewWorktreeTransitionID() WorktreeTransitionID {
	return WorktreeTransitionID("wtt:" + newUUIDv7String())
}
func ParseWorktreeTransitionID(s string) (WorktreeTransitionID, error) {
	v, err := parsePrefixedUUIDv7(s, "wtt")
	return WorktreeTransitionID(v), err
}
func WorktreeTransitionIDFromUUID(u uuid.UUID) (WorktreeTransitionID, error) {
	v, err := formatPrefixedUUIDv7("wtt", u)
	return WorktreeTransitionID(v), err
}
func (id WorktreeTransitionID) Validate() error {
	_, err := ParseWorktreeTransitionID(string(id))
	return err
}
func (id WorktreeTransitionID) String() string { return string(id) }
func (id WorktreeTransitionID) Family() string { return "wtt" }
func (id WorktreeTransitionID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *WorktreeTransitionID) UnmarshalText(b []byte) error {
	v, err := ParseWorktreeTransitionID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewIntegrationEventID() IntegrationEventID {
	return IntegrationEventID("int:" + newUUIDv7String())
}
func ParseIntegrationEventID(s string) (IntegrationEventID, error) {
	v, err := parsePrefixedUUIDv7(s, "int")
	return IntegrationEventID(v), err
}
func IntegrationEventIDFromUUID(u uuid.UUID) (IntegrationEventID, error) {
	v, err := formatPrefixedUUIDv7("int", u)
	return IntegrationEventID(v), err
}
func (id IntegrationEventID) Validate() error {
	_, err := ParseIntegrationEventID(string(id))
	return err
}
func (id IntegrationEventID) String() string { return string(id) }
func (id IntegrationEventID) Family() string { return "int" }
func (id IntegrationEventID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *IntegrationEventID) UnmarshalText(b []byte) error {
	v, err := ParseIntegrationEventID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewRecoveryCaptureRequestID() RecoveryCaptureRequestID {
	return RecoveryCaptureRequestID("recreq:" + newUUIDv7String())
}
func ParseRecoveryCaptureRequestID(s string) (RecoveryCaptureRequestID, error) {
	v, err := parsePrefixedUUIDv7(s, "recreq")
	return RecoveryCaptureRequestID(v), err
}
func RecoveryCaptureRequestIDFromUUID(u uuid.UUID) (RecoveryCaptureRequestID, error) {
	v, err := formatPrefixedUUIDv7("recreq", u)
	return RecoveryCaptureRequestID(v), err
}
func (id RecoveryCaptureRequestID) Validate() error {
	_, err := ParseRecoveryCaptureRequestID(string(id))
	return err
}
func (id RecoveryCaptureRequestID) String() string { return string(id) }
func (id RecoveryCaptureRequestID) Family() string { return "recreq" }
func (id RecoveryCaptureRequestID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *RecoveryCaptureRequestID) UnmarshalText(b []byte) error {
	v, err := ParseRecoveryCaptureRequestID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewRecoveryBundleID() RecoveryBundleID { return RecoveryBundleID("rec:" + newUUIDv7String()) }
func ParseRecoveryBundleID(s string) (RecoveryBundleID, error) {
	v, err := parsePrefixedUUIDv7(s, "rec")
	return RecoveryBundleID(v), err
}
func RecoveryBundleIDFromUUID(u uuid.UUID) (RecoveryBundleID, error) {
	v, err := formatPrefixedUUIDv7("rec", u)
	return RecoveryBundleID(v), err
}
func (id RecoveryBundleID) Validate() error { _, err := ParseRecoveryBundleID(string(id)); return err }
func (id RecoveryBundleID) String() string  { return string(id) }
func (id RecoveryBundleID) Family() string  { return "rec" }
func (id RecoveryBundleID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *RecoveryBundleID) UnmarshalText(b []byte) error {
	v, err := ParseRecoveryBundleID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewRecoveryApplicationID() RecoveryApplicationID {
	return RecoveryApplicationID("recapp:" + newUUIDv7String())
}
func ParseRecoveryApplicationID(s string) (RecoveryApplicationID, error) {
	v, err := parsePrefixedUUIDv7(s, "recapp")
	return RecoveryApplicationID(v), err
}
func RecoveryApplicationIDFromUUID(u uuid.UUID) (RecoveryApplicationID, error) {
	v, err := formatPrefixedUUIDv7("recapp", u)
	return RecoveryApplicationID(v), err
}
func (id RecoveryApplicationID) Validate() error {
	_, err := ParseRecoveryApplicationID(string(id))
	return err
}
func (id RecoveryApplicationID) String() string { return string(id) }
func (id RecoveryApplicationID) Family() string { return "recapp" }
func (id RecoveryApplicationID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *RecoveryApplicationID) UnmarshalText(b []byte) error {
	v, err := ParseRecoveryApplicationID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewTaskID() TaskID { return TaskID("task:" + newUUIDv7String()) }
func ParseTaskID(s string) (TaskID, error) {
	v, err := parsePrefixedUUIDv7(s, "task")
	return TaskID(v), err
}
func TaskIDFromUUID(u uuid.UUID) (TaskID, error) {
	v, err := formatPrefixedUUIDv7("task", u)
	return TaskID(v), err
}
func (id TaskID) Validate() error { _, err := ParseTaskID(string(id)); return err }
func (id TaskID) String() string  { return string(id) }
func (id TaskID) Family() string  { return "task" }
func (id TaskID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *TaskID) UnmarshalText(b []byte) error {
	v, err := ParseTaskID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewWorkstreamID() WorkstreamID { return WorkstreamID("ws:" + newUUIDv7String()) }
func ParseWorkstreamID(s string) (WorkstreamID, error) {
	v, err := parsePrefixedUUIDv7(s, "ws")
	return WorkstreamID(v), err
}
func WorkstreamIDFromUUID(u uuid.UUID) (WorkstreamID, error) {
	v, err := formatPrefixedUUIDv7("ws", u)
	return WorkstreamID(v), err
}
func (id WorkstreamID) Validate() error { _, err := ParseWorkstreamID(string(id)); return err }
func (id WorkstreamID) String() string  { return string(id) }
func (id WorkstreamID) Family() string  { return "ws" }
func (id WorkstreamID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *WorkstreamID) UnmarshalText(b []byte) error {
	v, err := ParseWorkstreamID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewExecutionLaneID() ExecutionLaneID { return ExecutionLaneID("lane:" + newUUIDv7String()) }
func ParseExecutionLaneID(s string) (ExecutionLaneID, error) {
	v, err := parsePrefixedUUIDv7(s, "lane")
	return ExecutionLaneID(v), err
}
func ExecutionLaneIDFromUUID(u uuid.UUID) (ExecutionLaneID, error) {
	v, err := formatPrefixedUUIDv7("lane", u)
	return ExecutionLaneID(v), err
}
func (id ExecutionLaneID) Validate() error { _, err := ParseExecutionLaneID(string(id)); return err }
func (id ExecutionLaneID) String() string  { return string(id) }
func (id ExecutionLaneID) Family() string  { return "lane" }
func (id ExecutionLaneID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *ExecutionLaneID) UnmarshalText(b []byte) error {
	v, err := ParseExecutionLaneID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewWorkEpisodeID() WorkEpisodeID { return WorkEpisodeID("ep:" + newUUIDv7String()) }
func ParseWorkEpisodeID(s string) (WorkEpisodeID, error) {
	v, err := parsePrefixedUUIDv7(s, "ep")
	return WorkEpisodeID(v), err
}
func WorkEpisodeIDFromUUID(u uuid.UUID) (WorkEpisodeID, error) {
	v, err := formatPrefixedUUIDv7("ep", u)
	return WorkEpisodeID(v), err
}
func (id WorkEpisodeID) Validate() error { _, err := ParseWorkEpisodeID(string(id)); return err }
func (id WorkEpisodeID) String() string  { return string(id) }
func (id WorkEpisodeID) Family() string  { return "ep" }
func (id WorkEpisodeID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *WorkEpisodeID) UnmarshalText(b []byte) error {
	v, err := ParseWorkEpisodeID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewOperationBurstID() OperationBurstID { return OperationBurstID("burst:" + newUUIDv7String()) }
func ParseOperationBurstID(s string) (OperationBurstID, error) {
	v, err := parsePrefixedUUIDv7(s, "burst")
	return OperationBurstID(v), err
}
func OperationBurstIDFromUUID(u uuid.UUID) (OperationBurstID, error) {
	v, err := formatPrefixedUUIDv7("burst", u)
	return OperationBurstID(v), err
}
func (id OperationBurstID) Validate() error { _, err := ParseOperationBurstID(string(id)); return err }
func (id OperationBurstID) String() string  { return string(id) }
func (id OperationBurstID) Family() string  { return "burst" }
func (id OperationBurstID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *OperationBurstID) UnmarshalText(b []byte) error {
	v, err := ParseOperationBurstID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewAttemptID() AttemptID { return AttemptID("att:" + newUUIDv7String()) }
func ParseAttemptID(s string) (AttemptID, error) {
	v, err := parsePrefixedUUIDv7(s, "att")
	return AttemptID(v), err
}
func AttemptIDFromUUID(u uuid.UUID) (AttemptID, error) {
	v, err := formatPrefixedUUIDv7("att", u)
	return AttemptID(v), err
}
func (id AttemptID) Validate() error { _, err := ParseAttemptID(string(id)); return err }
func (id AttemptID) String() string  { return string(id) }
func (id AttemptID) Family() string  { return "att" }
func (id AttemptID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *AttemptID) UnmarshalText(b []byte) error {
	v, err := ParseAttemptID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewCompetingAttemptGroupID() CompetingAttemptGroupID {
	return CompetingAttemptGroupID("cmp:" + newUUIDv7String())
}
func ParseCompetingAttemptGroupID(s string) (CompetingAttemptGroupID, error) {
	v, err := parsePrefixedUUIDv7(s, "cmp")
	return CompetingAttemptGroupID(v), err
}
func CompetingAttemptGroupIDFromUUID(u uuid.UUID) (CompetingAttemptGroupID, error) {
	v, err := formatPrefixedUUIDv7("cmp", u)
	return CompetingAttemptGroupID(v), err
}
func (id CompetingAttemptGroupID) Validate() error {
	_, err := ParseCompetingAttemptGroupID(string(id))
	return err
}
func (id CompetingAttemptGroupID) String() string { return string(id) }
func (id CompetingAttemptGroupID) Family() string { return "cmp" }
func (id CompetingAttemptGroupID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *CompetingAttemptGroupID) UnmarshalText(b []byte) error {
	v, err := ParseCompetingAttemptGroupID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewResultEvidenceID() ResultEvidenceID { return ResultEvidenceID("result:" + newUUIDv7String()) }
func ParseResultEvidenceID(s string) (ResultEvidenceID, error) {
	v, err := parsePrefixedUUIDv7(s, "result")
	return ResultEvidenceID(v), err
}
func ResultEvidenceIDFromUUID(u uuid.UUID) (ResultEvidenceID, error) {
	v, err := formatPrefixedUUIDv7("result", u)
	return ResultEvidenceID(v), err
}
func (id ResultEvidenceID) Validate() error { _, err := ParseResultEvidenceID(string(id)); return err }
func (id ResultEvidenceID) String() string  { return string(id) }
func (id ResultEvidenceID) Family() string  { return "result" }
func (id ResultEvidenceID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *ResultEvidenceID) UnmarshalText(b []byte) error {
	v, err := ParseResultEvidenceID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

// AtomID always uses prefix "atom:", NEVER "mem:".
func NewAtomID() AtomID { return AtomID("atom:" + newUUIDv7String()) }
func ParseAtomID(s string) (AtomID, error) {
	v, err := parsePrefixedUUIDv7(s, "atom")
	return AtomID(v), err
}
func AtomIDFromUUID(u uuid.UUID) (AtomID, error) {
	v, err := formatPrefixedUUIDv7("atom", u)
	return AtomID(v), err
}
func (id AtomID) Validate() error { _, err := ParseAtomID(string(id)); return err }
func (id AtomID) String() string  { return string(id) }
func (id AtomID) Family() string  { return "atom" }
func (id AtomID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *AtomID) UnmarshalText(b []byte) error {
	v, err := ParseAtomID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewProcedureID() ProcedureID { return ProcedureID("proc:" + newUUIDv7String()) }
func ParseProcedureID(s string) (ProcedureID, error) {
	v, err := parsePrefixedUUIDv7(s, "proc")
	return ProcedureID(v), err
}
func ProcedureIDFromUUID(u uuid.UUID) (ProcedureID, error) {
	v, err := formatPrefixedUUIDv7("proc", u)
	return ProcedureID(v), err
}
func (id ProcedureID) Validate() error { _, err := ParseProcedureID(string(id)); return err }
func (id ProcedureID) String() string  { return string(id) }
func (id ProcedureID) Family() string  { return "proc" }
func (id ProcedureID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *ProcedureID) UnmarshalText(b []byte) error {
	v, err := ParseProcedureID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewRevisionProposalID() RevisionProposalID {
	return RevisionProposalID("proposal:" + newUUIDv7String())
}
func ParseRevisionProposalID(s string) (RevisionProposalID, error) {
	v, err := parsePrefixedUUIDv7(s, "proposal")
	return RevisionProposalID(v), err
}
func RevisionProposalIDFromUUID(u uuid.UUID) (RevisionProposalID, error) {
	v, err := formatPrefixedUUIDv7("proposal", u)
	return RevisionProposalID(v), err
}
func (id RevisionProposalID) Validate() error {
	_, err := ParseRevisionProposalID(string(id))
	return err
}
func (id RevisionProposalID) String() string { return string(id) }
func (id RevisionProposalID) Family() string { return "proposal" }
func (id RevisionProposalID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *RevisionProposalID) UnmarshalText(b []byte) error {
	v, err := ParseRevisionProposalID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewCoreMembershipID() CoreMembershipID { return CoreMembershipID("coremem:" + newUUIDv7String()) }
func ParseCoreMembershipID(s string) (CoreMembershipID, error) {
	v, err := parsePrefixedUUIDv7(s, "coremem")
	return CoreMembershipID(v), err
}
func CoreMembershipIDFromUUID(u uuid.UUID) (CoreMembershipID, error) {
	v, err := formatPrefixedUUIDv7("coremem", u)
	return CoreMembershipID(v), err
}
func (id CoreMembershipID) Validate() error { _, err := ParseCoreMembershipID(string(id)); return err }
func (id CoreMembershipID) String() string  { return string(id) }
func (id CoreMembershipID) Family() string  { return "coremem" }
func (id CoreMembershipID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *CoreMembershipID) UnmarshalText(b []byte) error {
	v, err := ParseCoreMembershipID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewWorkArtifactID() WorkArtifactID { return WorkArtifactID("art:" + newUUIDv7String()) }
func ParseWorkArtifactID(s string) (WorkArtifactID, error) {
	v, err := parsePrefixedUUIDv7(s, "art")
	return WorkArtifactID(v), err
}
func WorkArtifactIDFromUUID(u uuid.UUID) (WorkArtifactID, error) {
	v, err := formatPrefixedUUIDv7("art", u)
	return WorkArtifactID(v), err
}
func (id WorkArtifactID) Validate() error { _, err := ParseWorkArtifactID(string(id)); return err }
func (id WorkArtifactID) String() string  { return string(id) }
func (id WorkArtifactID) Family() string  { return "art" }
func (id WorkArtifactID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *WorkArtifactID) UnmarshalText(b []byte) error {
	v, err := ParseWorkArtifactID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewDuplicateGroupID() DuplicateGroupID { return DuplicateGroupID("dup:" + newUUIDv7String()) }
func ParseDuplicateGroupID(s string) (DuplicateGroupID, error) {
	v, err := parsePrefixedUUIDv7(s, "dup")
	return DuplicateGroupID(v), err
}
func DuplicateGroupIDFromUUID(u uuid.UUID) (DuplicateGroupID, error) {
	v, err := formatPrefixedUUIDv7("dup", u)
	return DuplicateGroupID(v), err
}
func (id DuplicateGroupID) Validate() error { _, err := ParseDuplicateGroupID(string(id)); return err }
func (id DuplicateGroupID) String() string  { return string(id) }
func (id DuplicateGroupID) Family() string  { return "dup" }
func (id DuplicateGroupID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *DuplicateGroupID) UnmarshalText(b []byte) error {
	v, err := ParseDuplicateGroupID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewRecallNeedID() RecallNeedID { return RecallNeedID("need:" + newUUIDv7String()) }
func ParseRecallNeedID(s string) (RecallNeedID, error) {
	v, err := parsePrefixedUUIDv7(s, "need")
	return RecallNeedID(v), err
}
func RecallNeedIDFromUUID(u uuid.UUID) (RecallNeedID, error) {
	v, err := formatPrefixedUUIDv7("need", u)
	return RecallNeedID(v), err
}
func (id RecallNeedID) Validate() error { _, err := ParseRecallNeedID(string(id)); return err }
func (id RecallNeedID) String() string  { return string(id) }
func (id RecallNeedID) Family() string  { return "need" }
func (id RecallNeedID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *RecallNeedID) UnmarshalText(b []byte) error {
	v, err := ParseRecallNeedID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewPresentationAttemptID() PresentationAttemptID {
	return PresentationAttemptID("present:" + newUUIDv7String())
}
func ParsePresentationAttemptID(s string) (PresentationAttemptID, error) {
	v, err := parsePrefixedUUIDv7(s, "present")
	return PresentationAttemptID(v), err
}
func PresentationAttemptIDFromUUID(u uuid.UUID) (PresentationAttemptID, error) {
	v, err := formatPrefixedUUIDv7("present", u)
	return PresentationAttemptID(v), err
}
func (id PresentationAttemptID) Validate() error {
	_, err := ParsePresentationAttemptID(string(id))
	return err
}
func (id PresentationAttemptID) String() string { return string(id) }
func (id PresentationAttemptID) Family() string { return "present" }
func (id PresentationAttemptID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *PresentationAttemptID) UnmarshalText(b []byte) error {
	v, err := ParsePresentationAttemptID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

// 7 Prefixed 64-hex SHA-256 ID Families

func SourceObservationIDFromDigest(d [32]byte) SourceObservationID {
	return SourceObservationID(formatPrefixedDigest("obs", d))
}
func ParseSourceObservationID(s string) (SourceObservationID, error) {
	v, err := parsePrefixedDigest(s, "obs")
	return SourceObservationID(v), err
}
func (id SourceObservationID) Validate() error {
	_, err := ParseSourceObservationID(string(id))
	return err
}
func (id SourceObservationID) Digest() ([32]byte, error) {
	p, err := splitIDFamily(string(id), "obs")
	if err != nil {
		return [32]byte{}, err
	}
	return parseDigest64(p)
}
func (id SourceObservationID) String() string { return string(id) }
func (id SourceObservationID) Family() string { return "obs" }
func (id SourceObservationID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *SourceObservationID) UnmarshalText(b []byte) error {
	v, err := ParseSourceObservationID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func HostOccurrenceIDFromDigest(d [32]byte) HostOccurrenceID {
	return HostOccurrenceID(formatPrefixedDigest("occ", d))
}
func ParseHostOccurrenceID(s string) (HostOccurrenceID, error) {
	v, err := parsePrefixedDigest(s, "occ")
	return HostOccurrenceID(v), err
}
func (id HostOccurrenceID) Validate() error { _, err := ParseHostOccurrenceID(string(id)); return err }
func (id HostOccurrenceID) Digest() ([32]byte, error) {
	p, err := splitIDFamily(string(id), "occ")
	if err != nil {
		return [32]byte{}, err
	}
	return parseDigest64(p)
}
func (id HostOccurrenceID) String() string { return string(id) }
func (id HostOccurrenceID) Family() string { return "occ" }
func (id HostOccurrenceID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *HostOccurrenceID) UnmarshalText(b []byte) error {
	v, err := ParseHostOccurrenceID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func SourceReceiptIDFromDigest(d [32]byte) SourceReceiptID {
	return SourceReceiptID(formatPrefixedDigest("src", d))
}
func ParseSourceReceiptID(s string) (SourceReceiptID, error) {
	v, err := parsePrefixedDigest(s, "src")
	return SourceReceiptID(v), err
}
func (id SourceReceiptID) Validate() error { _, err := ParseSourceReceiptID(string(id)); return err }
func (id SourceReceiptID) Digest() ([32]byte, error) {
	p, err := splitIDFamily(string(id), "src")
	if err != nil {
		return [32]byte{}, err
	}
	return parseDigest64(p)
}
func (id SourceReceiptID) String() string { return string(id) }
func (id SourceReceiptID) Family() string { return "src" }
func (id SourceReceiptID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *SourceReceiptID) UnmarshalText(b []byte) error {
	v, err := ParseSourceReceiptID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func WikiProjectionIDFromDigest(d [32]byte) WikiProjectionID {
	return WikiProjectionID(formatPrefixedDigest("wiki", d))
}
func ParseWikiProjectionID(s string) (WikiProjectionID, error) {
	v, err := parsePrefixedDigest(s, "wiki")
	return WikiProjectionID(v), err
}
func (id WikiProjectionID) Validate() error { _, err := ParseWikiProjectionID(string(id)); return err }
func (id WikiProjectionID) Digest() ([32]byte, error) {
	p, err := splitIDFamily(string(id), "wiki")
	if err != nil {
		return [32]byte{}, err
	}
	return parseDigest64(p)
}
func (id WikiProjectionID) String() string { return string(id) }
func (id WikiProjectionID) Family() string { return "wiki" }
func (id WikiProjectionID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *WikiProjectionID) UnmarshalText(b []byte) error {
	v, err := ParseWikiProjectionID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func CoreProjectionIDFromDigest(d [32]byte) CoreProjectionID {
	return CoreProjectionID(formatPrefixedDigest("core", d))
}
func ParseCoreProjectionID(s string) (CoreProjectionID, error) {
	v, err := parsePrefixedDigest(s, "core")
	return CoreProjectionID(v), err
}
func (id CoreProjectionID) Validate() error { _, err := ParseCoreProjectionID(string(id)); return err }
func (id CoreProjectionID) Digest() ([32]byte, error) {
	p, err := splitIDFamily(string(id), "core")
	if err != nil {
		return [32]byte{}, err
	}
	return parseDigest64(p)
}
func (id CoreProjectionID) String() string { return string(id) }
func (id CoreProjectionID) Family() string { return "core" }
func (id CoreProjectionID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *CoreProjectionID) UnmarshalText(b []byte) error {
	v, err := ParseCoreProjectionID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func ScenarioIDFromDigest(d [32]byte) ScenarioID {
	return ScenarioID(formatPrefixedDigest("scenario", d))
}
func ParseScenarioID(s string) (ScenarioID, error) {
	v, err := parsePrefixedDigest(s, "scenario")
	return ScenarioID(v), err
}
func (id ScenarioID) Validate() error { _, err := ParseScenarioID(string(id)); return err }
func (id ScenarioID) Digest() ([32]byte, error) {
	p, err := splitIDFamily(string(id), "scenario")
	if err != nil {
		return [32]byte{}, err
	}
	return parseDigest64(p)
}
func (id ScenarioID) String() string { return string(id) }
func (id ScenarioID) Family() string { return "scenario" }
func (id ScenarioID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *ScenarioID) UnmarshalText(b []byte) error {
	v, err := ParseScenarioID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func CasIDFromDigest(d [32]byte) CasID { return CasID(formatPrefixedDigest("cas", d)) }
func ParseCasID(s string) (CasID, error) {
	v, err := parsePrefixedDigest(s, "cas")
	return CasID(v), err
}
func (id CasID) Validate() error { _, err := ParseCasID(string(id)); return err }
func (id CasID) Digest() ([32]byte, error) {
	p, err := splitIDFamily(string(id), "cas")
	if err != nil {
		return [32]byte{}, err
	}
	return parseDigest64(p)
}
func (id CasID) String() string               { return string(id) }
func (id CasID) Family() string               { return "cas" }
func (id CasID) MarshalText() ([]byte, error) { return marshalValidatedString(string(id), id.Validate) }
func (id *CasID) UnmarshalText(b []byte) error {
	v, err := ParseCasID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

// 4 Bare UUIDv7 ID Families

func NewCommandID() CommandID { return CommandID(newUUIDv7String()) }
func ParseCommandID(s string) (CommandID, error) {
	if _, err := ParseUUIDv7(s); err != nil {
		return "", err
	}
	return CommandID(s), nil
}
func CommandIDFromUUID(u uuid.UUID) (CommandID, error) {
	if err := ValidateUUIDv7(u); err != nil {
		return "", err
	}
	return CommandID(u.String()), nil
}
func (id CommandID) Validate() error { _, err := ParseCommandID(string(id)); return err }
func (id CommandID) String() string  { return string(id) }
func (id CommandID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *CommandID) UnmarshalText(b []byte) error {
	v, err := ParseCommandID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewJobID() JobID { return JobID(newUUIDv7String()) }
func ParseJobID(s string) (JobID, error) {
	if _, err := ParseUUIDv7(s); err != nil {
		return "", err
	}
	return JobID(s), nil
}
func JobIDFromUUID(u uuid.UUID) (JobID, error) {
	if err := ValidateUUIDv7(u); err != nil {
		return "", err
	}
	return JobID(u.String()), nil
}
func (id JobID) Validate() error              { _, err := ParseJobID(string(id)); return err }
func (id JobID) String() string               { return string(id) }
func (id JobID) MarshalText() ([]byte, error) { return marshalValidatedString(string(id), id.Validate) }
func (id *JobID) UnmarshalText(b []byte) error {
	v, err := ParseJobID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewRequestID() RequestID { return RequestID(newUUIDv7String()) }
func ParseRequestID(s string) (RequestID, error) {
	if _, err := ParseUUIDv7(s); err != nil {
		return "", err
	}
	return RequestID(s), nil
}
func RequestIDFromUUID(u uuid.UUID) (RequestID, error) {
	if err := ValidateUUIDv7(u); err != nil {
		return "", err
	}
	return RequestID(u.String()), nil
}
func (id RequestID) Validate() error { _, err := ParseRequestID(string(id)); return err }
func (id RequestID) String() string  { return string(id) }
func (id RequestID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *RequestID) UnmarshalText(b []byte) error {
	v, err := ParseRequestID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

func NewRevisionID() RevisionID { return RevisionID(newUUIDv7String()) }
func ParseRevisionID(s string) (RevisionID, error) {
	if _, err := ParseUUIDv7(s); err != nil {
		return "", err
	}
	return RevisionID(s), nil
}
func RevisionIDFromUUID(u uuid.UUID) (RevisionID, error) {
	if err := ValidateUUIDv7(u); err != nil {
		return "", err
	}
	return RevisionID(u.String()), nil
}
func (id RevisionID) Validate() error { _, err := ParseRevisionID(string(id)); return err }
func (id RevisionID) String() string  { return string(id) }
func (id RevisionID) MarshalText() ([]byte, error) {
	return marshalValidatedString(string(id), id.Validate)
}
func (id *RevisionID) UnmarshalText(b []byte) error {
	v, err := ParseRevisionID(string(b))
	if err == nil {
		*id = v
	}
	return err
}

// AnyPublicID holds any of the 36 public prefixed ID families
// (all 40 prefixed families excluding puse:, pneg:, need:, present:).
type AnyPublicID struct {
	Family string
	Value  string
}

func ParseAnyPublicID(s string) (AnyPublicID, error) {
	family, _, ok := strings.Cut(s, ":")
	if !ok {
		return AnyPublicID{}, ErrMissingIDSeparator
	}
	var err error
	switch family {
	case "obs":
		_, err = ParseSourceObservationID(s)
	case "occ":
		_, err = ParseHostOccurrenceID(s)
	case "src":
		_, err = ParseSourceReceiptID(s)
	case "cap":
		_, err = ParseCaptureReceiptID(s)
	case "outage":
		_, err = ParseCaptureOutageIntervalID(s)
	case "op":
		_, err = ParseOperationID(s)
	case "se":
		_, err = ParseScopeEffectID(s)
	case "wb":
		_, err = ParseWorkBindingRevisionID(s)
	case "repo":
		_, err = ParseRepositoryID(s)
	case "wt":
		_, err = ParseWorktreeID(s)
	case "wts":
		_, err = ParseWorktreeSnapshotID(s)
	case "wtt":
		_, err = ParseWorktreeTransitionID(s)
	case "int":
		_, err = ParseIntegrationEventID(s)
	case "recreq":
		_, err = ParseRecoveryCaptureRequestID(s)
	case "rec":
		_, err = ParseRecoveryBundleID(s)
	case "recapp":
		_, err = ParseRecoveryApplicationID(s)
	case "task":
		_, err = ParseTaskID(s)
	case "ws":
		_, err = ParseWorkstreamID(s)
	case "lane":
		_, err = ParseExecutionLaneID(s)
	case "ep":
		_, err = ParseWorkEpisodeID(s)
	case "burst":
		_, err = ParseOperationBurstID(s)
	case "att":
		_, err = ParseAttemptID(s)
	case "cmp":
		_, err = ParseCompetingAttemptGroupID(s)
	case "result":
		_, err = ParseResultEvidenceID(s)
	case "atom":
		_, err = ParseAtomID(s)
	case "proc":
		_, err = ParseProcedureID(s)
	case "proposal":
		_, err = ParseRevisionProposalID(s)
	case "coremem":
		_, err = ParseCoreMembershipID(s)
	case "sdig":
		_, err = ParseSemanticDigestID(s)
	case "srun":
		_, err = ParseSemanticDerivationRunID(s)
	case "wiki":
		_, err = ParseWikiProjectionID(s)
	case "core":
		_, err = ParseCoreProjectionID(s)
	case "scenario":
		_, err = ParseScenarioID(s)
	case "art":
		_, err = ParseWorkArtifactID(s)
	case "dup":
		_, err = ParseDuplicateGroupID(s)
	case "cas":
		_, err = ParseCasID(s)
	default:
		return AnyPublicID{}, ErrUnknownIDFamily
	}
	if err != nil {
		return AnyPublicID{}, err
	}
	return AnyPublicID{Family: family, Value: s}, nil
}

// --- Composite References ---

// ParseNumberedRevision parses `<id>@<u32>` with positive u32 and no leading zeros.
func ParseNumberedRevision[T ~string](value string, parseID func(string) (T, error)) (T, uint32, error) {
	var zero T
	idx := strings.LastIndexByte(value, '@')
	if idx < 0 {
		return zero, 0, ErrInvalidComposite
	}
	idPart := value[:idx]
	revPart := value[idx+1:]
	id, err := parseID(idPart)
	if err != nil {
		return zero, 0, err
	}
	rev64, err := strconv.ParseUint(revPart, 10, 32)
	if err != nil || rev64 == 0 {
		return zero, 0, ErrInvalidComposite
	}
	rev := uint32(rev64)
	if fmt.Sprintf("%s@%d", string(id), rev) != value {
		return zero, 0, ErrInvalidComposite
	}
	return id, rev, nil
}

func FormatNumberedRevision[T ~string](id T, rev uint32) string {
	return fmt.Sprintf("%s@%d", string(id), rev)
}

func ParseOperationRevision(s string) (OperationID, uint32, error) {
	return ParseNumberedRevision(s, ParseOperationID)
}

func ParseHostOccurrenceRevision(s string) (HostOccurrenceID, uint32, error) {
	return ParseNumberedRevision(s, ParseHostOccurrenceID)
}

func ParseLaneRevision(s string) (ExecutionLaneID, uint32, error) {
	return ParseNumberedRevision(s, ParseExecutionLaneID)
}

func ParseWorktreeRevision(s string) (WorktreeID, uint32, error) {
	return ParseNumberedRevision(s, ParseWorktreeID)
}

func ParseTransitionRevision(s string) (WorktreeTransitionID, uint32, error) {
	return ParseNumberedRevision(s, ParseWorktreeTransitionID)
}

// EvidenceCandidateRef represents `<obs>:<ver>:<64hex>`.
type EvidenceCandidateRef struct {
	ObservationID           SourceObservationID
	CanonicalizationVersion uint32
	SpanHash                string
}

func (r EvidenceCandidateRef) String() string {
	return fmt.Sprintf("%s:%d:%s", r.ObservationID, r.CanonicalizationVersion, r.SpanHash)
}

func ParseEvidenceCandidateRef(value string) (EvidenceCandidateRef, error) {
	lastColon := strings.LastIndexByte(value, ':')
	if lastColon < 0 {
		return EvidenceCandidateRef{}, ErrInvalidComposite
	}
	spanHash := value[lastColon+1:]
	if !isLowerHex64(spanHash) {
		return EvidenceCandidateRef{}, ErrInvalidComposite
	}
	rest := value[:lastColon]
	prevColon := strings.LastIndexByte(rest, ':')
	if prevColon < 0 {
		return EvidenceCandidateRef{}, ErrInvalidComposite
	}
	verText := rest[prevColon+1:]
	ver64, err := strconv.ParseUint(verText, 10, 32)
	if err != nil || ver64 == 0 || strconv.FormatUint(ver64, 10) != verText {
		return EvidenceCandidateRef{}, ErrInvalidComposite
	}
	obsID, err := ParseSourceObservationID(rest[:prevColon])
	if err != nil {
		return EvidenceCandidateRef{}, ErrInvalidComposite
	}
	return EvidenceCandidateRef{
		ObservationID:           obsID,
		CanonicalizationVersion: uint32(ver64),
		SpanHash:                spanHash,
	}, nil
}

// SemanticJobTarget encodes either a bare episode RevisionID or `source:v1:<first>/<last>`.
type SemanticJobTarget struct {
	EpisodeRevision    *RevisionID
	FirstObservationID SourceObservationID
	LastObservationID  SourceObservationID
}

func (t SemanticJobTarget) IsSource() bool { return t.EpisodeRevision == nil }

func (t SemanticJobTarget) Encode() (string, error) {
	if t.EpisodeRevision != nil {
		if err := t.EpisodeRevision.Validate(); err != nil {
			return "", err
		}
		return t.EpisodeRevision.String(), nil
	}
	if err := t.FirstObservationID.Validate(); err != nil {
		return "", err
	}
	if err := t.LastObservationID.Validate(); err != nil {
		return "", err
	}
	return fmt.Sprintf("source:v1:%s/%s", t.FirstObservationID, t.LastObservationID), nil
}

func ParseSemanticJobTarget(value string) (SemanticJobTarget, error) {
	if len(value) > 256 {
		return SemanticJobTarget{}, ErrInvalidComposite
	}
	var out SemanticJobTarget
	if rest, ok := strings.CutPrefix(value, "source:v1:"); ok {
		firstStr, lastStr, ok := strings.Cut(rest, "/")
		if !ok {
			return SemanticJobTarget{}, ErrInvalidComposite
		}
		first, err := ParseSourceObservationID(firstStr)
		if err != nil {
			return SemanticJobTarget{}, ErrInvalidComposite
		}
		last, err := ParseSourceObservationID(lastStr)
		if err != nil {
			return SemanticJobTarget{}, ErrInvalidComposite
		}
		out = SemanticJobTarget{FirstObservationID: first, LastObservationID: last}
	} else {
		rev, err := ParseRevisionID(value)
		if err != nil {
			return SemanticJobTarget{}, ErrInvalidComposite
		}
		out = SemanticJobTarget{EpisodeRevision: &rev}
	}
	encoded, err := out.Encode()
	if err != nil || encoded != value {
		return SemanticJobTarget{}, ErrInvalidComposite
	}
	return out, nil
}

// ValidObjectReference matches Rust query.rs valid_object_reference.
func ValidObjectReference(value string) bool {
	if _, err := ParseAnyPublicID(value); err == nil {
		return true
	}
	if _, err := ParseProcedureUsageID(value); err == nil {
		return true
	}
	if _, err := ParseProcedureNegativeEvidenceID(value); err == nil {
		return true
	}
	if _, err := ParseRevisionID(value); err == nil {
		return true
	}
	if _, _, err := ParseOperationRevision(value); err == nil {
		return true
	}
	if _, _, err := ParseTransitionRevision(value); err == nil {
		return true
	}
	return false
}

// ValidTargetReference matches Rust query.rs valid_target_reference.
func ValidTargetReference(value string) bool {
	if len(value) > 512 {
		return false
	}
	if ValidObjectReference(value) {
		return true
	}
	_, err := ParseEvidenceCandidateRef(value)
	return err == nil
}
