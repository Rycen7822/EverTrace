package model

import (
	"slices"

	"evertrace/core/codec"
)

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

func DeriveAtomDeletionGuards(
	atomID AtomID,
	kind AtomKind,
	val AtomValue,
	scope Scope,
	sourceCohortRefs []string,
) (ObjectDeletionGuards, error) {
	if err := atomID.Validate(); err != nil {
		return ObjectDeletionGuards{}, err
	}
	return deriveAtomDeletionGuardsByKind(kind, val, scope, sourceCohortRefs)
}

func deriveAtomDeletionGuardsByKind(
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
	return deriveObjectDeletionGuardsByKind(
		ProposalTargetAtom,
		string(semKindJSON),
		[]string{string(payloadJSON)},
		string(scopeJSON),
		NormalizeDeletionGuardRefs(sourceCohortRefs),
	)
}

func DeriveProcedureDeletionGuards(
	procID ProcedureID,
	draft ProcedureDraft,
	sourceCohortRefs []string,
) (ObjectDeletionGuards, error) {
	if err := procID.Validate(); err != nil {
		return ObjectDeletionGuards{}, err
	}
	return deriveProcedureDeletionGuardsByKind(draft, sourceCohortRefs)
}

func deriveProcedureDeletionGuardsByKind(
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
	return deriveObjectDeletionGuardsByKind(
		ProposalTargetProcedure,
		string(semKindJSON),
		[]string{string(payloadJSON)},
		string(scopeJSON),
		NormalizeDeletionGuardRefs(sourceCohortRefs),
	)
}

func DeriveCoreMembershipDeletionGuards(
	cmID CoreMembershipID,
	atomRevID RevisionID,
	scopeIdentity CoreScopeIdentity,
	sourceCohortRefs []string,
) (ObjectDeletionGuards, error) {
	if err := cmID.Validate(); err != nil {
		return ObjectDeletionGuards{}, err
	}
	return deriveCoreMembershipDeletionGuardsByKind(atomRevID, scopeIdentity, sourceCohortRefs)
}

func deriveCoreMembershipDeletionGuardsByKind(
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
	return deriveObjectDeletionGuardsByKind(
		ProposalTargetCoreMembership,
		"core_membership",
		[]string{string(payloadJSON)},
		string(scopeJSON),
		NormalizeDeletionGuardRefs(sourceCohortRefs),
	)
}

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
		g, err := deriveAtomDeletionGuardsByKind(d.Kind, d.Value, d.Scope, prop.SourceCohortRefs)
		if err != nil {
			return "", ObjectDeletionGuards{}, false, err
		}
		return "atom", g, true, nil
	case ProposalTargetProcedure:
		if prop.Payload.Procedure == nil || prop.Payload.Procedure.Operation != ProposalOpCreate || prop.Payload.Procedure.Draft == nil {
			return "", ObjectDeletionGuards{}, false, nil
		}
		d := prop.Payload.Procedure.Draft
		g, err := deriveProcedureDeletionGuardsByKind(*d, prop.SourceCohortRefs)
		if err != nil {
			return "", ObjectDeletionGuards{}, false, err
		}
		return "procedure", g, true, nil
	case ProposalTargetCoreMembership:
		if prop.Payload.CoreMembership == nil || prop.Payload.CoreMembership.Action != CoreActionCreate {
			return "", ObjectDeletionGuards{}, false, nil
		}
		cm := prop.Payload.CoreMembership
		g, err := deriveCoreMembershipDeletionGuardsByKind(cm.AtomRevisionID, cm.ScopeIdentity, prop.SourceCohortRefs)
		if err != nil {
			return "", ObjectDeletionGuards{}, false, err
		}
		return "core_membership", g, true, nil
	default:
		return "", ObjectDeletionGuards{}, false, nil
	}
}
