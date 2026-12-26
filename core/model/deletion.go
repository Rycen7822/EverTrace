package model

import (
	"encoding/hex"
	"fmt"
	"slices"

	"evertrace/core/canonical"
	"evertrace/core/codec"
)

const (
	ObjectDeletionLedgerSchemaVersion uint16 = 1
	MaxDeletedRevisions                      = 256
	MaxSuppressionRefs                       = 512

	FutureCueFieldRegistryVersion uint32 = 1
	FutureCueCompilerVersion      uint32 = 1
	MaxRecallRefs                        = 32
	MaxRecallText                        = 512
)

type ObjectDeletionTarget struct {
	Kind             ProposalTargetKind `json:"kind"`
	AtomID           AtomID             `json:"atom_id,omitempty"`
	ProcedureID      ProcedureID        `json:"procedure_id,omitempty"`
	CoreMembershipID CoreMembershipID   `json:"core_membership_id,omitempty"`
}

func (t ObjectDeletionTarget) KindName() string { return string(t.Kind) }

func (t ObjectDeletionTarget) ObjectRef() string {
	switch t.Kind {
	case ProposalTargetAtom:
		return t.AtomID.String()
	case ProposalTargetProcedure:
		return t.ProcedureID.String()
	case ProposalTargetCoreMembership:
		return t.CoreMembershipID.String()
	default:
		return ""
	}
}

func (t ObjectDeletionTarget) Validate() error {
	switch t.Kind {
	case ProposalTargetAtom:
		return t.AtomID.Validate()
	case ProposalTargetProcedure:
		return t.ProcedureID.Validate()
	case ProposalTargetCoreMembership:
		return t.CoreMembershipID.Validate()
	default:
		return NewError(ErrorInvalidInput, "invalid object deletion target")
	}
}

func (t ObjectDeletionTarget) MarshalJSON() ([]byte, error) {
	if err := t.Validate(); err != nil {
		return nil, err
	}
	switch t.Kind {
	case ProposalTargetAtom:
		return codec.MarshalCanonical(struct {
			Kind   ProposalTargetKind `json:"kind"`
			AtomID AtomID             `json:"atom_id"`
		}{Kind: t.Kind, AtomID: t.AtomID})
	case ProposalTargetProcedure:
		return codec.MarshalCanonical(struct {
			Kind        ProposalTargetKind `json:"kind"`
			ProcedureID ProcedureID        `json:"procedure_id"`
		}{Kind: t.Kind, ProcedureID: t.ProcedureID})
	case ProposalTargetCoreMembership:
		return codec.MarshalCanonical(struct {
			Kind             ProposalTargetKind `json:"kind"`
			CoreMembershipID CoreMembershipID   `json:"core_membership_id"`
		}{Kind: t.Kind, CoreMembershipID: t.CoreMembershipID})
	default:
		return nil, NewError(ErrorInvalidInput, "invalid object deletion target")
	}
}

func (t *ObjectDeletionTarget) UnmarshalJSON(data []byte) error {
	tag, err := codec.PeekTag(data, "kind")
	if err != nil {
		return err
	}
	switch ProposalTargetKind(tag) {
	case ProposalTargetAtom:
		var v struct {
			Kind   ProposalTargetKind `json:"kind"`
			AtomID AtomID             `json:"atom_id"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*t = ObjectDeletionTarget{Kind: ProposalTargetAtom, AtomID: v.AtomID}
	case ProposalTargetProcedure:
		var v struct {
			Kind        ProposalTargetKind `json:"kind"`
			ProcedureID ProcedureID        `json:"procedure_id"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*t = ObjectDeletionTarget{Kind: ProposalTargetProcedure, ProcedureID: v.ProcedureID}
	case ProposalTargetCoreMembership:
		var v struct {
			Kind             ProposalTargetKind `json:"kind"`
			CoreMembershipID CoreMembershipID   `json:"core_membership_id"`
		}
		if err := codec.UnmarshalStrict(data, &v); err != nil {
			return err
		}
		*t = ObjectDeletionTarget{Kind: ProposalTargetCoreMembership, CoreMembershipID: v.CoreMembershipID}
	default:
		return fmt.Errorf("%w: kind=%q", codec.ErrUnknownDiscriminator, tag)
	}
	return t.Validate()
}

type ObjectDeletionPhase string

const (
	ObjectDeletionPending ObjectDeletionPhase = "pending"
	ObjectDeletionPurged  ObjectDeletionPhase = "purged"
)

type ObjectDeletionGuards struct {
	SemanticKindHash          string `json:"semantic_kind_hash"`
	CanonicalPayloadHash      string `json:"canonical_payload_hash"`
	ScopeIdentityHash         string `json:"scope_identity_hash"`
	SourceDerivationGuardHash string `json:"source_derivation_guard_hash"`
}

func DeriveObjectDeletionGuards(
	target ObjectDeletionTarget,
	semanticKind string,
	canonicalPayloads []string,
	scopeIdentity string,
	sourceDerivationRefs []string,
) (ObjectDeletionGuards, error) {
	if err := target.Validate(); err != nil {
		return ObjectDeletionGuards{}, err
	}
	return deriveObjectDeletionGuardsByKind(
		target.Kind, semanticKind, canonicalPayloads, scopeIdentity, sourceDerivationRefs,
	)
}

func deriveObjectDeletionGuardsByKind(
	kind ProposalTargetKind,
	semanticKind string,
	canonicalPayloads []string,
	scopeIdentity string,
	sourceDerivationRefs []string,
) (ObjectDeletionGuards, error) {
	if !kind.Valid() {
		return ObjectDeletionGuards{}, NewError(ErrorInvalidInput, "invalid object deletion target kind")
	}
	if semanticKind == "" || len(canonicalPayloads) == 0 || scopeIdentity == "" || !strictlySortedStrings(sourceDerivationRefs) {
		return ObjectDeletionGuards{}, NewError(ErrorInvalidInput, "invalid object deletion guard inputs")
	}
	for _, p := range canonicalPayloads {
		if p == "" {
			return ObjectDeletionGuards{}, NewError(ErrorInvalidInput, "canonical_payloads must not contain empty entries")
		}
	}
	kindName := string(kind)
	d1, err := canonical.SHA256("object_deletion_semantic_kind", 1, canonical.Seq(
		canonical.String(kindName), canonical.String(semanticKind),
	))
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	d2, err := canonical.SHA256("object_deletion_canonical_payload", 1, canonicalStringSeq(canonicalPayloads))
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	d3, err := canonical.SHA256("object_deletion_scope_identity", 1, canonical.Seq(
		canonical.String(kindName), canonical.String(scopeIdentity),
	))
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	d4, err := canonical.SHA256("object_deletion_source_derivation_guard", 1, canonical.Seq(
		canonical.String(kindName),
		canonical.String(semanticKind),
		canonical.String(scopeIdentity),
		canonicalStringSeq(sourceDerivationRefs),
	))
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	return ObjectDeletionGuards{
		SemanticKindHash:          hex.EncodeToString(d1[:]),
		CanonicalPayloadHash:      hex.EncodeToString(d2[:]),
		ScopeIdentityHash:         hex.EncodeToString(d3[:]),
		SourceDerivationGuardHash: hex.EncodeToString(d4[:]),
	}, nil
}

type ObjectDeletionLedgerEvent struct {
	SchemaVersion                        uint16                        `json:"schema_version"`
	Target                               ObjectDeletionTarget          `json:"target"`
	Phase                                ObjectDeletionPhase           `json:"phase"`
	ExactRevisionIDs                     codec.NonNilSlice[RevisionID] `json:"exact_revision_ids"`
	SemanticKindHash                     string                        `json:"semantic_kind_hash"`
	CanonicalPayloadHash                 string                        `json:"canonical_payload_hash"`
	ScopeIdentityHash                    string                        `json:"scope_identity_hash"`
	SourceDerivationGuardHash            string                        `json:"source_derivation_guard_hash"`
	DefaultRetrievalSuppressionRefHashes codec.NonNilSlice[string]     `json:"default_retrieval_suppression_ref_hashes"`
	DeletionGeneration                   uint64                        `json:"deletion_generation"`
	RecordedAtUS                         int64                         `json:"recorded_at_us"`
	PurgeJobID                           JobID                         `json:"purge_job_id"`
	PurgeJobAuditRef                     *string                       `json:"purge_job_audit_ref"`
}

func (e ObjectDeletionLedgerEvent) Validate() error {
	if err := e.Target.Validate(); err != nil {
		return err
	}
	if err := e.PurgeJobID.Validate(); err != nil {
		return err
	}
	if e.SchemaVersion != ObjectDeletionLedgerSchemaVersion ||
		len(e.ExactRevisionIDs) == 0 || len(e.ExactRevisionIDs) > MaxDeletedRevisions || !strictlySortedStrings(e.ExactRevisionIDs) ||
		!codec.IsLowerHex(e.SemanticKindHash, 64) || !codec.IsLowerHex(e.CanonicalPayloadHash, 64) ||
		!codec.IsLowerHex(e.ScopeIdentityHash, 64) || !codec.IsLowerHex(e.SourceDerivationGuardHash, 64) ||
		len(e.DefaultRetrievalSuppressionRefHashes) > MaxSuppressionRefs ||
		!strictlySortedStrings(e.DefaultRetrievalSuppressionRefHashes) ||
		e.DeletionGeneration == 0 || e.RecordedAtUS < 0 {
		return NewError(ErrorInvalidInput, "invalid object deletion ledger event")
	}
	for _, r := range e.ExactRevisionIDs {
		if err := r.Validate(); err != nil {
			return err
		}
	}
	for _, h := range e.DefaultRetrievalSuppressionRefHashes {
		if !codec.IsLowerHex(h, 64) {
			return NewError(ErrorInvalidInput, "invalid suppression hash")
		}
	}
	switch e.Phase {
	case ObjectDeletionPending:
		if e.PurgeJobAuditRef != nil {
			return NewError(ErrorInvalidInput, "pending deletion must not have purge_job_audit_ref")
		}
	case ObjectDeletionPurged:
		if e.PurgeJobAuditRef == nil || *e.PurgeJobAuditRef != e.PurgeJobID.String() {
			return NewError(ErrorInvalidInput, "purged deletion requires purge_job_audit_ref == purge_job_id")
		}
	default:
		return NewError(ErrorInvalidInput, "unknown deletion phase")
	}
	return nil
}

func (e ObjectDeletionLedgerEvent) ValidateSuccessor(next ObjectDeletionLedgerEvent) error {
	if err := e.Validate(); err != nil {
		return err
	}
	if err := next.Validate(); err != nil {
		return err
	}
	if e.Phase != ObjectDeletionPending || next.Phase != ObjectDeletionPurged ||
		e.Target != next.Target ||
		!slices.Equal(e.ExactRevisionIDs, next.ExactRevisionIDs) ||
		e.SemanticKindHash != next.SemanticKindHash ||
		e.CanonicalPayloadHash != next.CanonicalPayloadHash ||
		e.ScopeIdentityHash != next.ScopeIdentityHash ||
		e.SourceDerivationGuardHash != next.SourceDerivationGuardHash ||
		!slices.Equal(e.DefaultRetrievalSuppressionRefHashes, next.DefaultRetrievalSuppressionRefHashes) ||
		e.DeletionGeneration != next.DeletionGeneration ||
		e.PurgeJobID != next.PurgeJobID ||
		e.RecordedAtUS > next.RecordedAtUS {
		return NewError(ErrorConflict, "invalid object deletion successor")
	}
	return nil
}

type ObjectReauthorizationRef struct {
	Target             ObjectDeletionTarget `json:"target"`
	DeletionGeneration uint64               `json:"deletion_generation"`
	PurgeJobAuditRef   string               `json:"purge_job_audit_ref"`
}
