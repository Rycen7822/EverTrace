package model

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"evertrace/core/codec"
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

func ValidateUUIDv7(u uuid.UUID) error {
	if u.Version() != 7 {
		return ErrWrongUUIDVersion
	}
	if (u[8] & 0xc0) != 0x80 {
		return ErrWrongUUIDVariant
	}
	return nil
}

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
	if !codec.IsLowerHex(payload, 64) {
		return "", ErrInvalidDigestID
	}
	return T(s), nil
}

func validDig[T ~string](id T, p string) error { _, err := parseDig[T](string(id), p); return err }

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

type (
	OperationID             string
	SemanticDigestID        string
	SemanticDerivationRunID string
	RepositoryID            string
	WorktreeID              string
	WorktreeSnapshotID      string
	TaskID                  string
	WorkstreamID            string
	ExecutionLaneID         string
	WorkEpisodeID           string
	AtomID                  string
	ProcedureID             string
	RevisionProposalID      string
	CoreMembershipID        string
)

type (
	SourceObservationID string
	SourceReceiptID     string
)

type (
	JobID      string
	RequestID  string
	RevisionID string
)

func NewOperationID() OperationID                    { return newID[OperationID]("op") }
func (id OperationID) Validate() error               { return validID(id, "op") }
func (id OperationID) String() string                { return string(id) }
func (id OperationID) MarshalText() ([]byte, error)  { return marshalID(id, "op") }
func (id *OperationID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "op") }

func NewSemanticDigestID() SemanticDigestID { return newID[SemanticDigestID]("sdig") }
func ParseSemanticDigestID(s string) (SemanticDigestID, error) {
	return parseID[SemanticDigestID](s, "sdig")
}
func (id SemanticDigestID) Validate() error               { return validID(id, "sdig") }
func (id SemanticDigestID) String() string                { return string(id) }
func (id SemanticDigestID) MarshalText() ([]byte, error)  { return marshalID(id, "sdig") }
func (id *SemanticDigestID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "sdig") }

func NewSemanticDerivationRunID() SemanticDerivationRunID {
	return newID[SemanticDerivationRunID]("srun")
}
func (id SemanticDerivationRunID) Validate() error               { return validID(id, "srun") }
func (id SemanticDerivationRunID) String() string                { return string(id) }
func (id SemanticDerivationRunID) MarshalText() ([]byte, error)  { return marshalID(id, "srun") }
func (id *SemanticDerivationRunID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "srun") }

func NewRepositoryID() RepositoryID                    { return newID[RepositoryID]("repo") }
func ParseRepositoryID(s string) (RepositoryID, error) { return parseID[RepositoryID](s, "repo") }
func (id RepositoryID) Validate() error                { return validID(id, "repo") }
func (id RepositoryID) String() string                 { return string(id) }
func (id RepositoryID) MarshalText() ([]byte, error)   { return marshalID(id, "repo") }
func (id *RepositoryID) UnmarshalText(b []byte) error  { return unmarshalID(id, b, "repo") }

func NewWorktreeID() WorktreeID                    { return newID[WorktreeID]("wt") }
func ParseWorktreeID(s string) (WorktreeID, error) { return parseID[WorktreeID](s, "wt") }
func (id WorktreeID) Validate() error              { return validID(id, "wt") }
func (id WorktreeID) String() string               { return string(id) }
func (id WorktreeID) MarshalText() ([]byte, error) { return marshalID(id, "wt") }
func (id *WorktreeID) UnmarshalText(b []byte) error {
	return unmarshalID(id, b, "wt")
}

func NewWorktreeSnapshotID() WorktreeSnapshotID             { return newID[WorktreeSnapshotID]("wts") }
func (id WorktreeSnapshotID) Validate() error               { return validID(id, "wts") }
func (id WorktreeSnapshotID) String() string                { return string(id) }
func (id WorktreeSnapshotID) MarshalText() ([]byte, error)  { return marshalID(id, "wts") }
func (id *WorktreeSnapshotID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "wts") }

func NewTaskID() TaskID                          { return newID[TaskID]("task") }
func ParseTaskID(s string) (TaskID, error)       { return parseID[TaskID](s, "task") }
func TaskIDFromUUID(u uuid.UUID) (TaskID, error) { return fromUUID[TaskID]("task", u) }
func (id TaskID) Validate() error                { return validID(id, "task") }
func (id TaskID) String() string                 { return string(id) }
func (id TaskID) MarshalText() ([]byte, error)   { return marshalID(id, "task") }
func (id *TaskID) UnmarshalText(b []byte) error  { return unmarshalID(id, b, "task") }

func NewWorkstreamID() WorkstreamID                          { return newID[WorkstreamID]("ws") }
func ParseWorkstreamID(s string) (WorkstreamID, error)       { return parseID[WorkstreamID](s, "ws") }
func WorkstreamIDFromUUID(u uuid.UUID) (WorkstreamID, error) { return fromUUID[WorkstreamID]("ws", u) }
func (id WorkstreamID) Validate() error                      { return validID(id, "ws") }
func (id WorkstreamID) String() string                       { return string(id) }
func (id WorkstreamID) MarshalText() ([]byte, error)         { return marshalID(id, "ws") }
func (id *WorkstreamID) UnmarshalText(b []byte) error        { return unmarshalID(id, b, "ws") }

func NewExecutionLaneID() ExecutionLaneID                { return newID[ExecutionLaneID]("lane") }
func (id ExecutionLaneID) Validate() error               { return validID(id, "lane") }
func (id ExecutionLaneID) String() string                { return string(id) }
func (id ExecutionLaneID) MarshalText() ([]byte, error)  { return marshalID(id, "lane") }
func (id *ExecutionLaneID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "lane") }

func NewWorkEpisodeID() WorkEpisodeID { return newID[WorkEpisodeID]("ep") }
func WorkEpisodeIDFromUUID(u uuid.UUID) (WorkEpisodeID, error) {
	return fromUUID[WorkEpisodeID]("ep", u)
}
func (id WorkEpisodeID) Validate() error               { return validID(id, "ep") }
func (id WorkEpisodeID) String() string                { return string(id) }
func (id WorkEpisodeID) MarshalText() ([]byte, error)  { return marshalID(id, "ep") }
func (id *WorkEpisodeID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "ep") }

func NewAtomID() AtomID                         { return newID[AtomID]("atom") }
func ParseAtomID(s string) (AtomID, error)      { return parseID[AtomID](s, "atom") }
func (id AtomID) Validate() error               { return validID(id, "atom") }
func (id AtomID) String() string                { return string(id) }
func (id AtomID) MarshalText() ([]byte, error)  { return marshalID(id, "atom") }
func (id *AtomID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "atom") }

func NewProcedureID() ProcedureID                    { return newID[ProcedureID]("proc") }
func ParseProcedureID(s string) (ProcedureID, error) { return parseID[ProcedureID](s, "proc") }
func (id ProcedureID) Validate() error               { return validID(id, "proc") }
func (id ProcedureID) String() string                { return string(id) }
func (id ProcedureID) MarshalText() ([]byte, error)  { return marshalID(id, "proc") }
func (id *ProcedureID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "proc") }

func NewRevisionProposalID() RevisionProposalID { return newID[RevisionProposalID]("proposal") }
func ParseRevisionProposalID(s string) (RevisionProposalID, error) {
	return parseID[RevisionProposalID](s, "proposal")
}
func RevisionProposalIDFromUUID(u uuid.UUID) (RevisionProposalID, error) {
	return fromUUID[RevisionProposalID]("proposal", u)
}
func (id RevisionProposalID) Validate() error               { return validID(id, "proposal") }
func (id RevisionProposalID) String() string                { return string(id) }
func (id RevisionProposalID) MarshalText() ([]byte, error)  { return marshalID(id, "proposal") }
func (id *RevisionProposalID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "proposal") }

func NewCoreMembershipID() CoreMembershipID { return newID[CoreMembershipID]("coremem") }
func ParseCoreMembershipID(s string) (CoreMembershipID, error) {
	return parseID[CoreMembershipID](s, "coremem")
}
func (id CoreMembershipID) Validate() error               { return validID(id, "coremem") }
func (id CoreMembershipID) String() string                { return string(id) }
func (id CoreMembershipID) MarshalText() ([]byte, error)  { return marshalID(id, "coremem") }
func (id *CoreMembershipID) UnmarshalText(b []byte) error { return unmarshalID(id, b, "coremem") }

func SourceObservationIDFromDigest(d [32]byte) SourceObservationID {
	return fromDig[SourceObservationID]("obs", d)
}
func ParseSourceObservationID(s string) (SourceObservationID, error) {
	return parseDig[SourceObservationID](s, "obs")
}
func (id SourceObservationID) Validate() error               { return validDig(id, "obs") }
func (id SourceObservationID) String() string                { return string(id) }
func (id SourceObservationID) MarshalText() ([]byte, error)  { return marshalDig(id, "obs") }
func (id *SourceObservationID) UnmarshalText(b []byte) error { return unmarshalDig(id, b, "obs") }

func SourceReceiptIDFromDigest(d [32]byte) SourceReceiptID { return fromDig[SourceReceiptID]("src", d) }
func ParseSourceReceiptID(s string) (SourceReceiptID, error) {
	return parseDig[SourceReceiptID](s, "src")
}
func (id SourceReceiptID) Validate() error               { return validDig(id, "src") }
func (id SourceReceiptID) String() string                { return string(id) }
func (id SourceReceiptID) MarshalText() ([]byte, error)  { return marshalDig(id, "src") }
func (id *SourceReceiptID) UnmarshalText(b []byte) error { return unmarshalDig(id, b, "src") }

func NewJobID() JobID                         { return newBare[JobID]() }
func ParseJobID(s string) (JobID, error)      { return parseBare[JobID](s) }
func (id JobID) Validate() error              { return validBare(id) }
func (id JobID) String() string               { return string(id) }
func (id JobID) MarshalText() ([]byte, error) { return marshalBare(id) }
func (id *JobID) UnmarshalText(b []byte) error {
	return unmarshalBare(id, b)
}

func NewRequestID() RequestID                     { return newBare[RequestID]() }
func (id RequestID) Validate() error              { return validBare(id) }
func (id RequestID) String() string               { return string(id) }
func (id RequestID) MarshalText() ([]byte, error) { return marshalBare(id) }
func (id *RequestID) UnmarshalText(b []byte) error {
	return unmarshalBare(id, b)
}

func NewRevisionID() RevisionID                    { return newBare[RevisionID]() }
func ParseRevisionID(s string) (RevisionID, error) { return parseBare[RevisionID](s) }
func (id RevisionID) Validate() error              { return validBare(id) }
func (id RevisionID) String() string               { return string(id) }
func (id RevisionID) MarshalText() ([]byte, error) { return marshalBare(id) }
func (id *RevisionID) UnmarshalText(b []byte) error {
	return unmarshalBare(id, b)
}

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
	"obs": publicIDDigest, "src": publicIDDigest,
	"wiki": publicIDDigest, "core": publicIDDigest, "scenario": publicIDDigest, "cas": publicIDDigest,
	"cap": publicIDUUIDv7, "outage": publicIDUUIDv7, "op": publicIDUUIDv7, "se": publicIDUUIDv7,
	"wb": publicIDUUIDv7, "repo": publicIDUUIDv7, "wt": publicIDUUIDv7, "wts": publicIDUUIDv7,
	"wtt": publicIDUUIDv7, "int": publicIDUUIDv7, "recreq": publicIDUUIDv7, "rec": publicIDUUIDv7,
	"recapp": publicIDUUIDv7, "task": publicIDUUIDv7, "ws": publicIDUUIDv7, "lane": publicIDUUIDv7,
	"ep": publicIDUUIDv7, "burst": publicIDUUIDv7, "att": publicIDUUIDv7, "cmp": publicIDUUIDv7,
	"atom": publicIDUUIDv7, "proc": publicIDUUIDv7, "proposal": publicIDUUIDv7,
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
	if !codec.IsLowerHex(spanHash, 64) {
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

func ValidObjectReference(value string) bool {
	if _, err := ParseAnyPublicID(value); err == nil {
		return true
	}
	if _, err := ParseRevisionID(value); err == nil {
		return true
	}
	return false
}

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
