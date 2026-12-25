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
	u, err := uuid.Parse(payload)
	if err != nil {
		return uuid.Nil, ErrInvalidUUID
	}
	if err := ValidateUUIDv7(u); err != nil {
		return uuid.Nil, err
	}
	if len(payload) != 36 || u.String() != payload {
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

// Shared generic codecs across all 44 ID families.

func newID[T ~string](p string) T { return T(p + ":" + newUUIDv7String()) }

func parseID[T ~string](s, p string) (T, error) {
	payload, err := splitIDFamily(s, p)
	if err != nil {
		return "", err
	}
	if _, err := ParseUUIDv7(payload); err != nil {
		return "", err
	}
	return T(s), nil
}

func fromUUID[T ~string](p string, u uuid.UUID) (T, error) {
	if err := ValidateUUIDv7(u); err != nil {
		return "", err
	}
	return T(p + ":" + u.String()), nil
}

func validID[T ~string](id T, p string) error { _, err := parseID[T](string(id), p); return err }

func marshalID[T ~string](id T, p string) ([]byte, error) {
	if err := validID(id, p); err != nil {
		return nil, err
	}
	return []byte(id), nil
}

func unmarshalID[T ~string](dst *T, b []byte, p string) error {
	v, err := parseID[T](string(b), p)
	if err == nil {
		*dst = v
	}
	return err
}

func fromDig[T ~string](p string, d [32]byte) T { return T(p + ":" + hex.EncodeToString(d[:])) }

func parseDig[T ~string](s, p string) (T, error) {
	payload, err := splitIDFamily(s, p)
	if err != nil {
		return "", err
	}
	if !isLowerHex64(payload) {
		return "", ErrInvalidDigestID
	}
	return T(s), nil
}

func validDig[T ~string](id T, p string) error { _, err := parseDig[T](string(id), p); return err }

func getDig[T ~string](id T, p string) ([32]byte, error) {
	payload, err := splitIDFamily(string(id), p)
	if err != nil {
		return [32]byte{}, err
	}
	return parseDigest64(payload)
}

func marshalDig[T ~string](id T, p string) ([]byte, error) {
	if err := validDig(id, p); err != nil {
		return nil, err
	}
	return []byte(id), nil
}

func unmarshalDig[T ~string](dst *T, b []byte, p string) error {
	v, err := parseDig[T](string(b), p)
	if err == nil {
		*dst = v
	}
	return err
}

func newBare[T ~string]() T { return T(newUUIDv7String()) }

func parseBare[T ~string](s string) (T, error) {
	if _, err := ParseUUIDv7(s); err != nil {
		return "", err
	}
	return T(s), nil
}

func fromBareUUID[T ~string](u uuid.UUID) (T, error) {
	if err := ValidateUUIDv7(u); err != nil {
		return "", err
	}
	return T(u.String()), nil
}

func validBare[T ~string](id T) error { _, err := ParseUUIDv7(string(id)); return err }

func marshalBare[T ~string](id T) ([]byte, error) {
	if err := validBare(id); err != nil {
		return nil, err
	}
	return []byte(id), nil
}

func unmarshalBare[T ~string](dst *T, b []byte) error {
	v, err := parseBare[T](string(b))
	if err == nil {
		*dst = v
	}
	return err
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

func NewCaptureReceiptID() CaptureReceiptID { return newID[CaptureReceiptID]("cap") }
func ParseCaptureReceiptID(s string) (CaptureReceiptID, error) {
	return parseID[CaptureReceiptID](s, "cap")
}
func CaptureReceiptIDFromUUID(u uuid.UUID) (CaptureReceiptID, error) {
	return fromUUID[CaptureReceiptID]("cap", u)
}
func (id CaptureReceiptID) Validate() error               { return validID(id, "cap") }
func (id CaptureReceiptID) String() string                { return string(id) }
func (id CaptureReceiptID) Family() string                { return "cap" }
func (id CaptureReceiptID) MarshalText() ([]byte, error)  { return marshalID(id, "cap") }
func (id *CaptureReceiptID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "cap") }

func NewCaptureOutageIntervalID() CaptureOutageIntervalID {
	return newID[CaptureOutageIntervalID]("outage")
}
func ParseCaptureOutageIntervalID(s string) (CaptureOutageIntervalID, error) {
	return parseID[CaptureOutageIntervalID](s, "outage")
}
func CaptureOutageIntervalIDFromUUID(u uuid.UUID) (CaptureOutageIntervalID, error) {
	return fromUUID[CaptureOutageIntervalID]("outage", u)
}
func (id CaptureOutageIntervalID) Validate() error               { return validID(id, "outage") }
func (id CaptureOutageIntervalID) String() string                { return string(id) }
func (id CaptureOutageIntervalID) Family() string                { return "outage" }
func (id CaptureOutageIntervalID) MarshalText() ([]byte, error)  { return marshalID(id, "outage") }
func (id *CaptureOutageIntervalID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "outage") }

func NewOperationID() OperationID                          { return newID[OperationID]("op") }
func ParseOperationID(s string) (OperationID, error)       { return parseID[OperationID](s, "op") }
func OperationIDFromUUID(u uuid.UUID) (OperationID, error) { return fromUUID[OperationID]("op", u) }
func (id OperationID) Validate() error                     { return validID(id, "op") }
func (id OperationID) String() string                      { return string(id) }
func (id OperationID) Family() string                      { return "op" }
func (id OperationID) MarshalText() ([]byte, error)        { return marshalID(id, "op") }
func (id *OperationID) UnmarshalText(b []byte) error       { return unmarshalID(id, b, "op") }

func NewScopeEffectID() ScopeEffectID                    { return newID[ScopeEffectID]("se") }
func ParseScopeEffectID(s string) (ScopeEffectID, error) { return parseID[ScopeEffectID](s, "se") }
func ScopeEffectIDFromUUID(u uuid.UUID) (ScopeEffectID, error) {
	return fromUUID[ScopeEffectID]("se", u)
}
func (id ScopeEffectID) Validate() error               { return validID(id, "se") }
func (id ScopeEffectID) String() string                { return string(id) }
func (id ScopeEffectID) Family() string                { return "se" }
func (id ScopeEffectID) MarshalText() ([]byte, error)  { return marshalID(id, "se") }
func (id *ScopeEffectID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "se") }

func NewWorkBindingRevisionID() WorkBindingRevisionID { return newID[WorkBindingRevisionID]("wb") }
func ParseWorkBindingRevisionID(s string) (WorkBindingRevisionID, error) {
	return parseID[WorkBindingRevisionID](s, "wb")
}
func WorkBindingRevisionIDFromUUID(u uuid.UUID) (WorkBindingRevisionID, error) {
	return fromUUID[WorkBindingRevisionID]("wb", u)
}
func (id WorkBindingRevisionID) Validate() error               { return validID(id, "wb") }
func (id WorkBindingRevisionID) String() string                { return string(id) }
func (id WorkBindingRevisionID) Family() string                { return "wb" }
func (id WorkBindingRevisionID) MarshalText() ([]byte, error)  { return marshalID(id, "wb") }
func (id *WorkBindingRevisionID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "wb") }

func NewProcedureUsageID() ProcedureUsageID { return newID[ProcedureUsageID]("puse") }
func ParseProcedureUsageID(s string) (ProcedureUsageID, error) {
	return parseID[ProcedureUsageID](s, "puse")
}
func ProcedureUsageIDFromUUID(u uuid.UUID) (ProcedureUsageID, error) {
	return fromUUID[ProcedureUsageID]("puse", u)
}
func (id ProcedureUsageID) Validate() error               { return validID(id, "puse") }
func (id ProcedureUsageID) String() string                { return string(id) }
func (id ProcedureUsageID) Family() string                { return "puse" }
func (id ProcedureUsageID) MarshalText() ([]byte, error)  { return marshalID(id, "puse") }
func (id *ProcedureUsageID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "puse") }

func NewProcedureNegativeEvidenceID() ProcedureNegativeEvidenceID {
	return newID[ProcedureNegativeEvidenceID]("pneg")
}
func ParseProcedureNegativeEvidenceID(s string) (ProcedureNegativeEvidenceID, error) {
	return parseID[ProcedureNegativeEvidenceID](s, "pneg")
}
func ProcedureNegativeEvidenceIDFromUUID(u uuid.UUID) (ProcedureNegativeEvidenceID, error) {
	return fromUUID[ProcedureNegativeEvidenceID]("pneg", u)
}
func (id ProcedureNegativeEvidenceID) Validate() error              { return validID(id, "pneg") }
func (id ProcedureNegativeEvidenceID) String() string               { return string(id) }
func (id ProcedureNegativeEvidenceID) Family() string               { return "pneg" }
func (id ProcedureNegativeEvidenceID) MarshalText() ([]byte, error) { return marshalID(id, "pneg") }
func (id *ProcedureNegativeEvidenceID) UnmarshalText(b []byte) error {
	return unmarshalID(id, b, "pneg")
}

func NewSemanticDigestID() SemanticDigestID { return newID[SemanticDigestID]("sdig") }
func ParseSemanticDigestID(s string) (SemanticDigestID, error) {
	return parseID[SemanticDigestID](s, "sdig")
}
func SemanticDigestIDFromUUID(u uuid.UUID) (SemanticDigestID, error) {
	return fromUUID[SemanticDigestID]("sdig", u)
}
func (id SemanticDigestID) Validate() error               { return validID(id, "sdig") }
func (id SemanticDigestID) String() string                { return string(id) }
func (id SemanticDigestID) Family() string                { return "sdig" }
func (id SemanticDigestID) MarshalText() ([]byte, error)  { return marshalID(id, "sdig") }
func (id *SemanticDigestID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "sdig") }

func NewSemanticDerivationRunID() SemanticDerivationRunID {
	return newID[SemanticDerivationRunID]("srun")
}
func ParseSemanticDerivationRunID(s string) (SemanticDerivationRunID, error) {
	return parseID[SemanticDerivationRunID](s, "srun")
}
func SemanticDerivationRunIDFromUUID(u uuid.UUID) (SemanticDerivationRunID, error) {
	return fromUUID[SemanticDerivationRunID]("srun", u)
}
func (id SemanticDerivationRunID) Validate() error               { return validID(id, "srun") }
func (id SemanticDerivationRunID) String() string                { return string(id) }
func (id SemanticDerivationRunID) Family() string                { return "srun" }
func (id SemanticDerivationRunID) MarshalText() ([]byte, error)  { return marshalID(id, "srun") }
func (id *SemanticDerivationRunID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "srun") }

func NewRepositoryID() RepositoryID                    { return newID[RepositoryID]("repo") }
func ParseRepositoryID(s string) (RepositoryID, error) { return parseID[RepositoryID](s, "repo") }
func RepositoryIDFromUUID(u uuid.UUID) (RepositoryID, error) {
	return fromUUID[RepositoryID]("repo", u)
}
func (id RepositoryID) Validate() error               { return validID(id, "repo") }
func (id RepositoryID) String() string                { return string(id) }
func (id RepositoryID) Family() string                { return "repo" }
func (id RepositoryID) MarshalText() ([]byte, error)  { return marshalID(id, "repo") }
func (id *RepositoryID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "repo") }

func NewWorktreeID() WorktreeID                          { return newID[WorktreeID]("wt") }
func ParseWorktreeID(s string) (WorktreeID, error)       { return parseID[WorktreeID](s, "wt") }
func WorktreeIDFromUUID(u uuid.UUID) (WorktreeID, error) { return fromUUID[WorktreeID]("wt", u) }
func (id WorktreeID) Validate() error                    { return validID(id, "wt") }
func (id WorktreeID) String() string                     { return string(id) }
func (id WorktreeID) Family() string                     { return "wt" }
func (id WorktreeID) MarshalText() ([]byte, error)       { return marshalID(id, "wt") }
func (id *WorktreeID) UnmarshalText(b []byte) error      { return unmarshalID(id, b, "wt") }

func NewWorktreeSnapshotID() WorktreeSnapshotID { return newID[WorktreeSnapshotID]("wts") }
func ParseWorktreeSnapshotID(s string) (WorktreeSnapshotID, error) {
	return parseID[WorktreeSnapshotID](s, "wts")
}
func WorktreeSnapshotIDFromUUID(u uuid.UUID) (WorktreeSnapshotID, error) {
	return fromUUID[WorktreeSnapshotID]("wts", u)
}
func (id WorktreeSnapshotID) Validate() error               { return validID(id, "wts") }
func (id WorktreeSnapshotID) String() string                { return string(id) }
func (id WorktreeSnapshotID) Family() string                { return "wts" }
func (id WorktreeSnapshotID) MarshalText() ([]byte, error)  { return marshalID(id, "wts") }
func (id *WorktreeSnapshotID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "wts") }

func NewWorktreeTransitionID() WorktreeTransitionID { return newID[WorktreeTransitionID]("wtt") }
func ParseWorktreeTransitionID(s string) (WorktreeTransitionID, error) {
	return parseID[WorktreeTransitionID](s, "wtt")
}
func WorktreeTransitionIDFromUUID(u uuid.UUID) (WorktreeTransitionID, error) {
	return fromUUID[WorktreeTransitionID]("wtt", u)
}
func (id WorktreeTransitionID) Validate() error               { return validID(id, "wtt") }
func (id WorktreeTransitionID) String() string                { return string(id) }
func (id WorktreeTransitionID) Family() string                { return "wtt" }
func (id WorktreeTransitionID) MarshalText() ([]byte, error)  { return marshalID(id, "wtt") }
func (id *WorktreeTransitionID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "wtt") }

func NewIntegrationEventID() IntegrationEventID { return newID[IntegrationEventID]("int") }
func ParseIntegrationEventID(s string) (IntegrationEventID, error) {
	return parseID[IntegrationEventID](s, "int")
}
func IntegrationEventIDFromUUID(u uuid.UUID) (IntegrationEventID, error) {
	return fromUUID[IntegrationEventID]("int", u)
}
func (id IntegrationEventID) Validate() error               { return validID(id, "int") }
func (id IntegrationEventID) String() string                { return string(id) }
func (id IntegrationEventID) Family() string                { return "int" }
func (id IntegrationEventID) MarshalText() ([]byte, error)  { return marshalID(id, "int") }
func (id *IntegrationEventID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "int") }

func NewRecoveryCaptureRequestID() RecoveryCaptureRequestID {
	return newID[RecoveryCaptureRequestID]("recreq")
}
func ParseRecoveryCaptureRequestID(s string) (RecoveryCaptureRequestID, error) {
	return parseID[RecoveryCaptureRequestID](s, "recreq")
}
func RecoveryCaptureRequestIDFromUUID(u uuid.UUID) (RecoveryCaptureRequestID, error) {
	return fromUUID[RecoveryCaptureRequestID]("recreq", u)
}
func (id RecoveryCaptureRequestID) Validate() error              { return validID(id, "recreq") }
func (id RecoveryCaptureRequestID) String() string               { return string(id) }
func (id RecoveryCaptureRequestID) Family() string               { return "recreq" }
func (id RecoveryCaptureRequestID) MarshalText() ([]byte, error) { return marshalID(id, "recreq") }
func (id *RecoveryCaptureRequestID) UnmarshalText(b []byte) error {
	return unmarshalID(id, b, "recreq")
}

func NewRecoveryBundleID() RecoveryBundleID { return newID[RecoveryBundleID]("rec") }
func ParseRecoveryBundleID(s string) (RecoveryBundleID, error) {
	return parseID[RecoveryBundleID](s, "rec")
}
func RecoveryBundleIDFromUUID(u uuid.UUID) (RecoveryBundleID, error) {
	return fromUUID[RecoveryBundleID]("rec", u)
}
func (id RecoveryBundleID) Validate() error               { return validID(id, "rec") }
func (id RecoveryBundleID) String() string                { return string(id) }
func (id RecoveryBundleID) Family() string                { return "rec" }
func (id RecoveryBundleID) MarshalText() ([]byte, error)  { return marshalID(id, "rec") }
func (id *RecoveryBundleID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "rec") }

func NewRecoveryApplicationID() RecoveryApplicationID { return newID[RecoveryApplicationID]("recapp") }
func ParseRecoveryApplicationID(s string) (RecoveryApplicationID, error) {
	return parseID[RecoveryApplicationID](s, "recapp")
}
func RecoveryApplicationIDFromUUID(u uuid.UUID) (RecoveryApplicationID, error) {
	return fromUUID[RecoveryApplicationID]("recapp", u)
}
func (id RecoveryApplicationID) Validate() error               { return validID(id, "recapp") }
func (id RecoveryApplicationID) String() string                { return string(id) }
func (id RecoveryApplicationID) Family() string                { return "recapp" }
func (id RecoveryApplicationID) MarshalText() ([]byte, error)  { return marshalID(id, "recapp") }
func (id *RecoveryApplicationID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "recapp") }

func NewTaskID() TaskID                          { return newID[TaskID]("task") }
func ParseTaskID(s string) (TaskID, error)       { return parseID[TaskID](s, "task") }
func TaskIDFromUUID(u uuid.UUID) (TaskID, error) { return fromUUID[TaskID]("task", u) }
func (id TaskID) Validate() error                { return validID(id, "task") }
func (id TaskID) String() string                 { return string(id) }
func (id TaskID) Family() string                 { return "task" }
func (id TaskID) MarshalText() ([]byte, error)   { return marshalID(id, "task") }
func (id *TaskID) UnmarshalText(b []byte) error  { return unmarshalID(id, b, "task") }

func NewWorkstreamID() WorkstreamID                          { return newID[WorkstreamID]("ws") }
func ParseWorkstreamID(s string) (WorkstreamID, error)       { return parseID[WorkstreamID](s, "ws") }
func WorkstreamIDFromUUID(u uuid.UUID) (WorkstreamID, error) { return fromUUID[WorkstreamID]("ws", u) }
func (id WorkstreamID) Validate() error                      { return validID(id, "ws") }
func (id WorkstreamID) String() string                       { return string(id) }
func (id WorkstreamID) Family() string                       { return "ws" }
func (id WorkstreamID) MarshalText() ([]byte, error)         { return marshalID(id, "ws") }
func (id *WorkstreamID) UnmarshalText(b []byte) error        { return unmarshalID(id, b, "ws") }

func NewExecutionLaneID() ExecutionLaneID { return newID[ExecutionLaneID]("lane") }
func ParseExecutionLaneID(s string) (ExecutionLaneID, error) {
	return parseID[ExecutionLaneID](s, "lane")
}
func ExecutionLaneIDFromUUID(u uuid.UUID) (ExecutionLaneID, error) {
	return fromUUID[ExecutionLaneID]("lane", u)
}
func (id ExecutionLaneID) Validate() error               { return validID(id, "lane") }
func (id ExecutionLaneID) String() string                { return string(id) }
func (id ExecutionLaneID) Family() string                { return "lane" }
func (id ExecutionLaneID) MarshalText() ([]byte, error)  { return marshalID(id, "lane") }
func (id *ExecutionLaneID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "lane") }

func NewWorkEpisodeID() WorkEpisodeID                    { return newID[WorkEpisodeID]("ep") }
func ParseWorkEpisodeID(s string) (WorkEpisodeID, error) { return parseID[WorkEpisodeID](s, "ep") }
func WorkEpisodeIDFromUUID(u uuid.UUID) (WorkEpisodeID, error) {
	return fromUUID[WorkEpisodeID]("ep", u)
}
func (id WorkEpisodeID) Validate() error               { return validID(id, "ep") }
func (id WorkEpisodeID) String() string                { return string(id) }
func (id WorkEpisodeID) Family() string                { return "ep" }
func (id WorkEpisodeID) MarshalText() ([]byte, error)  { return marshalID(id, "ep") }
func (id *WorkEpisodeID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "ep") }

func NewOperationBurstID() OperationBurstID { return newID[OperationBurstID]("burst") }
func ParseOperationBurstID(s string) (OperationBurstID, error) {
	return parseID[OperationBurstID](s, "burst")
}
func OperationBurstIDFromUUID(u uuid.UUID) (OperationBurstID, error) {
	return fromUUID[OperationBurstID]("burst", u)
}
func (id OperationBurstID) Validate() error               { return validID(id, "burst") }
func (id OperationBurstID) String() string                { return string(id) }
func (id OperationBurstID) Family() string                { return "burst" }
func (id OperationBurstID) MarshalText() ([]byte, error)  { return marshalID(id, "burst") }
func (id *OperationBurstID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "burst") }

func NewAttemptID() AttemptID                          { return newID[AttemptID]("att") }
func ParseAttemptID(s string) (AttemptID, error)       { return parseID[AttemptID](s, "att") }
func AttemptIDFromUUID(u uuid.UUID) (AttemptID, error) { return fromUUID[AttemptID]("att", u) }
func (id AttemptID) Validate() error                   { return validID(id, "att") }
func (id AttemptID) String() string                    { return string(id) }
func (id AttemptID) Family() string                    { return "att" }
func (id AttemptID) MarshalText() ([]byte, error)      { return marshalID(id, "att") }
func (id *AttemptID) UnmarshalText(b []byte) error     { return unmarshalID(id, b, "att") }

func NewCompetingAttemptGroupID() CompetingAttemptGroupID {
	return newID[CompetingAttemptGroupID]("cmp")
}
func ParseCompetingAttemptGroupID(s string) (CompetingAttemptGroupID, error) {
	return parseID[CompetingAttemptGroupID](s, "cmp")
}
func CompetingAttemptGroupIDFromUUID(u uuid.UUID) (CompetingAttemptGroupID, error) {
	return fromUUID[CompetingAttemptGroupID]("cmp", u)
}
func (id CompetingAttemptGroupID) Validate() error               { return validID(id, "cmp") }
func (id CompetingAttemptGroupID) String() string                { return string(id) }
func (id CompetingAttemptGroupID) Family() string                { return "cmp" }
func (id CompetingAttemptGroupID) MarshalText() ([]byte, error)  { return marshalID(id, "cmp") }
func (id *CompetingAttemptGroupID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "cmp") }

func NewResultEvidenceID() ResultEvidenceID { return newID[ResultEvidenceID]("result") }
func ParseResultEvidenceID(s string) (ResultEvidenceID, error) {
	return parseID[ResultEvidenceID](s, "result")
}
func ResultEvidenceIDFromUUID(u uuid.UUID) (ResultEvidenceID, error) {
	return fromUUID[ResultEvidenceID]("result", u)
}
func (id ResultEvidenceID) Validate() error               { return validID(id, "result") }
func (id ResultEvidenceID) String() string                { return string(id) }
func (id ResultEvidenceID) Family() string                { return "result" }
func (id ResultEvidenceID) MarshalText() ([]byte, error)  { return marshalID(id, "result") }
func (id *ResultEvidenceID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "result") }

// AtomID always uses prefix "atom:", NEVER "mem:".
func NewAtomID() AtomID                          { return newID[AtomID]("atom") }
func ParseAtomID(s string) (AtomID, error)       { return parseID[AtomID](s, "atom") }
func AtomIDFromUUID(u uuid.UUID) (AtomID, error) { return fromUUID[AtomID]("atom", u) }
func (id AtomID) Validate() error                { return validID(id, "atom") }
func (id AtomID) String() string                 { return string(id) }
func (id AtomID) Family() string                 { return "atom" }
func (id AtomID) MarshalText() ([]byte, error)   { return marshalID(id, "atom") }
func (id *AtomID) UnmarshalText(b []byte) error  { return unmarshalID(id, b, "atom") }

func NewProcedureID() ProcedureID                          { return newID[ProcedureID]("proc") }
func ParseProcedureID(s string) (ProcedureID, error)       { return parseID[ProcedureID](s, "proc") }
func ProcedureIDFromUUID(u uuid.UUID) (ProcedureID, error) { return fromUUID[ProcedureID]("proc", u) }
func (id ProcedureID) Validate() error                     { return validID(id, "proc") }
func (id ProcedureID) String() string                      { return string(id) }
func (id ProcedureID) Family() string                      { return "proc" }
func (id ProcedureID) MarshalText() ([]byte, error)        { return marshalID(id, "proc") }
func (id *ProcedureID) UnmarshalText(b []byte) error       { return unmarshalID(id, b, "proc") }

func NewRevisionProposalID() RevisionProposalID { return newID[RevisionProposalID]("proposal") }
func ParseRevisionProposalID(s string) (RevisionProposalID, error) {
	return parseID[RevisionProposalID](s, "proposal")
}
func RevisionProposalIDFromUUID(u uuid.UUID) (RevisionProposalID, error) {
	return fromUUID[RevisionProposalID]("proposal", u)
}
func (id RevisionProposalID) Validate() error               { return validID(id, "proposal") }
func (id RevisionProposalID) String() string                { return string(id) }
func (id RevisionProposalID) Family() string                { return "proposal" }
func (id RevisionProposalID) MarshalText() ([]byte, error)  { return marshalID(id, "proposal") }
func (id *RevisionProposalID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "proposal") }

func NewCoreMembershipID() CoreMembershipID { return newID[CoreMembershipID]("coremem") }
func ParseCoreMembershipID(s string) (CoreMembershipID, error) {
	return parseID[CoreMembershipID](s, "coremem")
}
func CoreMembershipIDFromUUID(u uuid.UUID) (CoreMembershipID, error) {
	return fromUUID[CoreMembershipID]("coremem", u)
}
func (id CoreMembershipID) Validate() error               { return validID(id, "coremem") }
func (id CoreMembershipID) String() string                { return string(id) }
func (id CoreMembershipID) Family() string                { return "coremem" }
func (id CoreMembershipID) MarshalText() ([]byte, error)  { return marshalID(id, "coremem") }
func (id *CoreMembershipID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "coremem") }

func NewWorkArtifactID() WorkArtifactID                    { return newID[WorkArtifactID]("art") }
func ParseWorkArtifactID(s string) (WorkArtifactID, error) { return parseID[WorkArtifactID](s, "art") }
func WorkArtifactIDFromUUID(u uuid.UUID) (WorkArtifactID, error) {
	return fromUUID[WorkArtifactID]("art", u)
}
func (id WorkArtifactID) Validate() error               { return validID(id, "art") }
func (id WorkArtifactID) String() string                { return string(id) }
func (id WorkArtifactID) Family() string                { return "art" }
func (id WorkArtifactID) MarshalText() ([]byte, error)  { return marshalID(id, "art") }
func (id *WorkArtifactID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "art") }

func NewDuplicateGroupID() DuplicateGroupID { return newID[DuplicateGroupID]("dup") }
func ParseDuplicateGroupID(s string) (DuplicateGroupID, error) {
	return parseID[DuplicateGroupID](s, "dup")
}
func DuplicateGroupIDFromUUID(u uuid.UUID) (DuplicateGroupID, error) {
	return fromUUID[DuplicateGroupID]("dup", u)
}
func (id DuplicateGroupID) Validate() error               { return validID(id, "dup") }
func (id DuplicateGroupID) String() string                { return string(id) }
func (id DuplicateGroupID) Family() string                { return "dup" }
func (id DuplicateGroupID) MarshalText() ([]byte, error)  { return marshalID(id, "dup") }
func (id *DuplicateGroupID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "dup") }

func NewRecallNeedID() RecallNeedID                    { return newID[RecallNeedID]("need") }
func ParseRecallNeedID(s string) (RecallNeedID, error) { return parseID[RecallNeedID](s, "need") }
func RecallNeedIDFromUUID(u uuid.UUID) (RecallNeedID, error) {
	return fromUUID[RecallNeedID]("need", u)
}
func (id RecallNeedID) Validate() error               { return validID(id, "need") }
func (id RecallNeedID) String() string                { return string(id) }
func (id RecallNeedID) Family() string                { return "need" }
func (id RecallNeedID) MarshalText() ([]byte, error)  { return marshalID(id, "need") }
func (id *RecallNeedID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "need") }

func NewPresentationAttemptID() PresentationAttemptID { return newID[PresentationAttemptID]("present") }
func ParsePresentationAttemptID(s string) (PresentationAttemptID, error) {
	return parseID[PresentationAttemptID](s, "present")
}
func PresentationAttemptIDFromUUID(u uuid.UUID) (PresentationAttemptID, error) {
	return fromUUID[PresentationAttemptID]("present", u)
}
func (id PresentationAttemptID) Validate() error               { return validID(id, "present") }
func (id PresentationAttemptID) String() string                { return string(id) }
func (id PresentationAttemptID) Family() string                { return "present" }
func (id PresentationAttemptID) MarshalText() ([]byte, error)  { return marshalID(id, "present") }
func (id *PresentationAttemptID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "present") }

// 7 Prefixed 64-hex SHA-256 ID Families

func SourceObservationIDFromDigest(d [32]byte) SourceObservationID {
	return fromDig[SourceObservationID]("obs", d)
}
func ParseSourceObservationID(s string) (SourceObservationID, error) {
	return parseDig[SourceObservationID](s, "obs")
}
func (id SourceObservationID) Validate() error               { return validDig(id, "obs") }
func (id SourceObservationID) Digest() ([32]byte, error)     { return getDig(id, "obs") }
func (id SourceObservationID) String() string                { return string(id) }
func (id SourceObservationID) Family() string                { return "obs" }
func (id SourceObservationID) MarshalText() ([]byte, error)  { return marshalDig(id, "obs") }
func (id *SourceObservationID) UnmarshalText(b []byte) error { return unmarshalDig(id, b, "obs") }

func HostOccurrenceIDFromDigest(d [32]byte) HostOccurrenceID {
	return fromDig[HostOccurrenceID]("occ", d)
}
func ParseHostOccurrenceID(s string) (HostOccurrenceID, error) {
	return parseDig[HostOccurrenceID](s, "occ")
}
func (id HostOccurrenceID) Validate() error               { return validDig(id, "occ") }
func (id HostOccurrenceID) Digest() ([32]byte, error)     { return getDig(id, "occ") }
func (id HostOccurrenceID) String() string                { return string(id) }
func (id HostOccurrenceID) Family() string                { return "occ" }
func (id HostOccurrenceID) MarshalText() ([]byte, error)  { return marshalDig(id, "occ") }
func (id *HostOccurrenceID) UnmarshalText(b []byte) error { return unmarshalDig(id, b, "occ") }

func SourceReceiptIDFromDigest(d [32]byte) SourceReceiptID { return fromDig[SourceReceiptID]("src", d) }
func ParseSourceReceiptID(s string) (SourceReceiptID, error) {
	return parseDig[SourceReceiptID](s, "src")
}
func (id SourceReceiptID) Validate() error               { return validDig(id, "src") }
func (id SourceReceiptID) Digest() ([32]byte, error)     { return getDig(id, "src") }
func (id SourceReceiptID) String() string                { return string(id) }
func (id SourceReceiptID) Family() string                { return "src" }
func (id SourceReceiptID) MarshalText() ([]byte, error)  { return marshalDig(id, "src") }
func (id *SourceReceiptID) UnmarshalText(b []byte) error { return unmarshalDig(id, b, "src") }

func WikiProjectionIDFromDigest(d [32]byte) WikiProjectionID {
	return fromDig[WikiProjectionID]("wiki", d)
}
func ParseWikiProjectionID(s string) (WikiProjectionID, error) {
	return parseDig[WikiProjectionID](s, "wiki")
}
func (id WikiProjectionID) Validate() error               { return validDig(id, "wiki") }
func (id WikiProjectionID) Digest() ([32]byte, error)     { return getDig(id, "wiki") }
func (id WikiProjectionID) String() string                { return string(id) }
func (id WikiProjectionID) Family() string                { return "wiki" }
func (id WikiProjectionID) MarshalText() ([]byte, error)  { return marshalDig(id, "wiki") }
func (id *WikiProjectionID) UnmarshalText(b []byte) error { return unmarshalDig(id, b, "wiki") }

func CoreProjectionIDFromDigest(d [32]byte) CoreProjectionID {
	return fromDig[CoreProjectionID]("core", d)
}
func ParseCoreProjectionID(s string) (CoreProjectionID, error) {
	return parseDig[CoreProjectionID](s, "core")
}
func (id CoreProjectionID) Validate() error               { return validDig(id, "core") }
func (id CoreProjectionID) Digest() ([32]byte, error)     { return getDig(id, "core") }
func (id CoreProjectionID) String() string                { return string(id) }
func (id CoreProjectionID) Family() string                { return "core" }
func (id CoreProjectionID) MarshalText() ([]byte, error)  { return marshalDig(id, "core") }
func (id *CoreProjectionID) UnmarshalText(b []byte) error { return unmarshalDig(id, b, "core") }

func ScenarioIDFromDigest(d [32]byte) ScenarioID    { return fromDig[ScenarioID]("scenario", d) }
func ParseScenarioID(s string) (ScenarioID, error)  { return parseDig[ScenarioID](s, "scenario") }
func (id ScenarioID) Validate() error               { return validDig(id, "scenario") }
func (id ScenarioID) Digest() ([32]byte, error)     { return getDig(id, "scenario") }
func (id ScenarioID) String() string                { return string(id) }
func (id ScenarioID) Family() string                { return "scenario" }
func (id ScenarioID) MarshalText() ([]byte, error)  { return marshalDig(id, "scenario") }
func (id *ScenarioID) UnmarshalText(b []byte) error { return unmarshalDig(id, b, "scenario") }

func CasIDFromDigest(d [32]byte) CasID         { return fromDig[CasID]("cas", d) }
func ParseCasID(s string) (CasID, error)       { return parseDig[CasID](s, "cas") }
func (id CasID) Validate() error               { return validDig(id, "cas") }
func (id CasID) Digest() ([32]byte, error)     { return getDig(id, "cas") }
func (id CasID) String() string                { return string(id) }
func (id CasID) Family() string                { return "cas" }
func (id CasID) MarshalText() ([]byte, error)  { return marshalDig(id, "cas") }
func (id *CasID) UnmarshalText(b []byte) error { return unmarshalDig(id, b, "cas") }

// 4 Bare UUIDv7 ID Families

func NewCommandID() CommandID                          { return newBare[CommandID]() }
func ParseCommandID(s string) (CommandID, error)       { return parseBare[CommandID](s) }
func CommandIDFromUUID(u uuid.UUID) (CommandID, error) { return fromBareUUID[CommandID](u) }
func (id CommandID) Validate() error                   { return validBare(id) }
func (id CommandID) String() string                    { return string(id) }
func (id CommandID) MarshalText() ([]byte, error)      { return marshalBare(id) }
func (id *CommandID) UnmarshalText(b []byte) error     { return unmarshalBare(id, b) }

func NewJobID() JobID                          { return newBare[JobID]() }
func ParseJobID(s string) (JobID, error)       { return parseBare[JobID](s) }
func JobIDFromUUID(u uuid.UUID) (JobID, error) { return fromBareUUID[JobID](u) }
func (id JobID) Validate() error               { return validBare(id) }
func (id JobID) String() string                { return string(id) }
func (id JobID) MarshalText() ([]byte, error)  { return marshalBare(id) }
func (id *JobID) UnmarshalText(b []byte) error { return unmarshalBare(id, b) }

func NewRequestID() RequestID                          { return newBare[RequestID]() }
func ParseRequestID(s string) (RequestID, error)       { return parseBare[RequestID](s) }
func RequestIDFromUUID(u uuid.UUID) (RequestID, error) { return fromBareUUID[RequestID](u) }
func (id RequestID) Validate() error                   { return validBare(id) }
func (id RequestID) String() string                    { return string(id) }
func (id RequestID) MarshalText() ([]byte, error)      { return marshalBare(id) }
func (id *RequestID) UnmarshalText(b []byte) error     { return unmarshalBare(id, b) }

func NewRevisionID() RevisionID                          { return newBare[RevisionID]() }
func ParseRevisionID(s string) (RevisionID, error)       { return parseBare[RevisionID](s) }
func RevisionIDFromUUID(u uuid.UUID) (RevisionID, error) { return fromBareUUID[RevisionID](u) }
func (id RevisionID) Validate() error                    { return validBare(id) }
func (id RevisionID) String() string                     { return string(id) }
func (id RevisionID) MarshalText() ([]byte, error)       { return marshalBare(id) }
func (id *RevisionID) UnmarshalText(b []byte) error      { return unmarshalBare(id, b) }

// AnyPublicID holds any of the 36 public prefixed ID families
// (all 40 prefixed families excluding puse:, pneg:, need:, present:).
type AnyPublicID struct {
	Family string
	Value  string
}

type publicIDKind uint8

const (
	publicIDUUIDv7 publicIDKind = iota + 1
	publicIDDigest
)

var publicIDFamilies = map[string]publicIDKind{
	"obs": publicIDDigest, "occ": publicIDDigest, "src": publicIDDigest,
	"wiki": publicIDDigest, "core": publicIDDigest, "scenario": publicIDDigest, "cas": publicIDDigest,
	"cap": publicIDUUIDv7, "outage": publicIDUUIDv7, "op": publicIDUUIDv7, "se": publicIDUUIDv7,
	"wb": publicIDUUIDv7, "repo": publicIDUUIDv7, "wt": publicIDUUIDv7, "wts": publicIDUUIDv7,
	"wtt": publicIDUUIDv7, "int": publicIDUUIDv7, "recreq": publicIDUUIDv7, "rec": publicIDUUIDv7,
	"recapp": publicIDUUIDv7, "task": publicIDUUIDv7, "ws": publicIDUUIDv7, "lane": publicIDUUIDv7,
	"ep": publicIDUUIDv7, "burst": publicIDUUIDv7, "att": publicIDUUIDv7, "cmp": publicIDUUIDv7,
	"result": publicIDUUIDv7, "atom": publicIDUUIDv7, "proc": publicIDUUIDv7, "proposal": publicIDUUIDv7,
	"coremem": publicIDUUIDv7, "sdig": publicIDUUIDv7, "srun": publicIDUUIDv7, "art": publicIDUUIDv7,
	"dup": publicIDUUIDv7,
}

func ParseAnyPublicID(s string) (AnyPublicID, error) {
	family, _, ok := strings.Cut(s, ":")
	if !ok {
		return AnyPublicID{}, ErrMissingIDSeparator
	}
	var err error
	switch publicIDFamilies[family] {
	case publicIDUUIDv7:
		_, err = parseID[string](s, family)
	case publicIDDigest:
		_, err = parseDig[string](s, family)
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
