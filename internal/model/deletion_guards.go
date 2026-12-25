package model

import (
	"slices"

	"evertrace/internal/codec"
)

// Fixed valid placeholder IDs used when deriving guards for Create proposals
// that do not yet carry an assigned object ID. DeriveObjectDeletionGuards hashes
// only target.KindName() ("atom" | "procedure" | "core_membership"), never the ID.
const (
	guardPlaceholderAtomID           AtomID           = "atom:01900000-0000-7000-8000-000000000000"
	guardPlaceholderProcedureID      ProcedureID      = "proc:01900000-0000-7000-8000-000000000000"
	guardPlaceholderCoreMembershipID CoreMembershipID = "coremem:01900000-0000-7000-8000-000000000000"
)

// NormalizeDeletionGuardRefs returns a non-nil, strictly sorted, deduplicated
// copy of refs with empty entries removed.
func NormalizeDeletionGuardRefs(refs []string) []string {
	if len(refs) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		if ref != "" {
			out = append(out, ref)
		}
	}
	if len(out) == 0 {
		return []string{}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// DeriveAtomDeletionGuards computes the 4 content-free ETC1 SHA-256 object_deletions
// guards for an Atom using the single canonical encoding shared across ForgetObject,
// ReviewService, extract, and dream:
//   - semantic_kind:      canonical JSON of AtomKind (matches Rust serde_json::to_string(&kind), e.g. `"fact"`)
//   - canonical_payload:  canonical JSON of AtomValue (semantic content independent of timestamps/source refs)
//   - scope_identity:     canonical JSON of Scope (matches Rust serde_json::to_string(&scope))
//   - source_derivation:  sorted unique non-empty sourceCohortRefs
func DeriveAtomDeletionGuards(
	atomID AtomID,
	kind AtomKind,
	val AtomValue,
	scope Scope,
	sourceCohortRefs []string,
) (ObjectDeletionGuards, error) {
	if !kind.Valid() {
		return ObjectDeletionGuards{}, NewError(ErrorInvalidInput, "invalid atom kind for deletion guards")
	}
	if err := scope.Validate(); err != nil {
		return ObjectDeletionGuards{}, err
	}
	semKindJSON, err := codec.MarshalCanonical(kind)
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	payloadJSON, err := codec.MarshalCanonical(val)
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	scopeJSON, err := codec.MarshalCanonical(scope)
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	return DeriveObjectDeletionGuards(
		ObjectDeletionTarget{Kind: ProposalTargetAtom, AtomID: atomID},
		string(semKindJSON),
		[]string{string(payloadJSON)},
		string(scopeJSON),
		NormalizeDeletionGuardRefs(sourceCohortRefs),
	)
}

// DeriveProcedureDeletionGuards computes the 4 content-free ETC1 SHA-256 object_deletions
// guards for a Procedure using the single canonical encoding shared across ForgetObject,
// ReviewService, extract, and dream:
//   - semantic_kind:      canonical JSON of ProcedureKind (matches Rust serde_json::to_string(&draft.kind))
//   - canonical_payload:  canonical JSON of ProcedureDraft with EvidenceRefs cleared
//     (semantic procedure content independent of derivation evidence refs)
//   - scope_identity:     canonical JSON of Scope (matches Rust serde_json::to_string(&draft.scope))
//   - source_derivation:  sorted unique non-empty sourceCohortRefs
func DeriveProcedureDeletionGuards(
	procID ProcedureID,
	draft ProcedureDraft,
	sourceCohortRefs []string,
) (ObjectDeletionGuards, error) {
	if !draft.Kind.Valid() {
		return ObjectDeletionGuards{}, NewError(ErrorInvalidInput, "invalid procedure kind for deletion guards")
	}
	if err := draft.Scope.ValidateForProcedure(); err != nil {
		return ObjectDeletionGuards{}, err
	}
	contentDraft := draft
	contentDraft.EvidenceRefs = codec.NonNilSlice[string]{}
	semKindJSON, err := codec.MarshalCanonical(draft.Kind)
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	payloadJSON, err := codec.MarshalCanonical(contentDraft)
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	scopeJSON, err := codec.MarshalCanonical(draft.Scope)
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	return DeriveObjectDeletionGuards(
		ObjectDeletionTarget{Kind: ProposalTargetProcedure, ProcedureID: procID},
		string(semKindJSON),
		[]string{string(payloadJSON)},
		string(scopeJSON),
		NormalizeDeletionGuardRefs(sourceCohortRefs),
	)
}

// DeriveCoreMembershipDeletionGuards computes the 4 content-free ETC1 SHA-256
// object_deletions guards for a CoreMembership matching Rust's encoding:
//   - semantic_kind:      literal "core_membership"
//   - canonical_payload:  canonical JSON of CoreMembershipProposalPayload{Action: CoreActionCreate, ...}
//   - scope_identity:     canonical JSON of CoreScopeIdentity
//   - source_derivation:  sorted unique non-empty sourceCohortRefs
func DeriveCoreMembershipDeletionGuards(
	cmID CoreMembershipID,
	atomRevID RevisionID,
	scopeIdentity CoreScopeIdentity,
	sourceCohortRefs []string,
) (ObjectDeletionGuards, error) {
	if err := atomRevID.Validate(); err != nil {
		return ObjectDeletionGuards{}, err
	}
	if err := scopeIdentity.Validate(); err != nil {
		return ObjectDeletionGuards{}, err
	}
	payload := CoreMembershipProposalPayload{
		Action:         CoreActionCreate,
		AtomRevisionID: atomRevID,
		ScopeIdentity:  scopeIdentity,
	}
	payloadJSON, err := codec.MarshalCanonical(payload)
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	scopeJSON, err := codec.MarshalCanonical(scopeIdentity)
	if err != nil {
		return ObjectDeletionGuards{}, err
	}
	return DeriveObjectDeletionGuards(
		ObjectDeletionTarget{Kind: ProposalTargetCoreMembership, CoreMembershipID: cmID},
		"core_membership",
		[]string{string(payloadJSON)},
		string(scopeJSON),
		NormalizeDeletionGuardRefs(sourceCohortRefs),
	)
}

// DeriveProposalDeletionGuards derives the canonical (targetKind, guards) for a
// root Create RevisionProposal (operation == Create && target_id == nil &&
// base_revision_id == nil). Non-Create proposals return ok=false.
func DeriveProposalDeletionGuards(prop RevisionProposal) (string, ObjectDeletionGuards, bool, error) {
	if prop.Operation != ProposalOpCreate || prop.TargetID != nil || prop.BaseRevisionID != nil {
		return "", ObjectDeletionGuards{}, false, nil
	}
	switch prop.Payload.Kind {
	case ProposalTargetAtom:
		if prop.Payload.Atom == nil || prop.Payload.Atom.Operation != ProposalOpCreate || prop.Payload.Atom.Draft == nil {
			return "", ObjectDeletionGuards{}, false, nil
		}
		d := prop.Payload.Atom.Draft
		g, err := DeriveAtomDeletionGuards(guardPlaceholderAtomID, d.Kind, d.Value, d.Scope, prop.SourceCohortRefs)
		if err != nil {
			return "", ObjectDeletionGuards{}, false, err
		}
		return "atom", g, true, nil
	case ProposalTargetProcedure:
		if prop.Payload.Procedure == nil || prop.Payload.Procedure.Operation != ProposalOpCreate || prop.Payload.Procedure.Draft == nil {
			return "", ObjectDeletionGuards{}, false, nil
		}
		d := prop.Payload.Procedure.Draft
		g, err := DeriveProcedureDeletionGuards(guardPlaceholderProcedureID, *d, prop.SourceCohortRefs)
		if err != nil {
			return "", ObjectDeletionGuards{}, false, err
		}
		return "procedure", g, true, nil
	case ProposalTargetCoreMembership:
		if prop.Payload.CoreMembership == nil || prop.Payload.CoreMembership.Action != CoreActionCreate {
			return "", ObjectDeletionGuards{}, false, nil
		}
		cm := prop.Payload.CoreMembership
		g, err := DeriveCoreMembershipDeletionGuards(guardPlaceholderCoreMembershipID, cm.AtomRevisionID, cm.ScopeIdentity, prop.SourceCohortRefs)
		if err != nil {
			return "", ObjectDeletionGuards{}, false, err
		}
		return "core_membership", g, true, nil
	default:
		return "", ObjectDeletionGuards{}, false, nil
	}
}
