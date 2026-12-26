package migrate

import (
	"encoding/json"
	"fmt"

	"evertrace/core/codec"
	"evertrace/core/model"
)

type convertedProposal struct {
	Proposal            model.RevisionProposal
	CanonicalJSON       string
	SuppressionKey      model.ProposalSuppressionKey
	AcceptanceAuthority *string
	ScopeKind           *string
	RepositoryID        *string
	WorktreeID          *string
	TaskID              *string
}

func convertLegacyProposal(rawValue json.RawMessage) (*convertedProposal, error) {
	normalized, err := normalizeLegacyProposalJSON(rawValue)
	if err != nil {
		return nil, err
	}
	var p model.RevisionProposal
	if err := codec.UnmarshalStrict(normalized, &p); err != nil {
		return nil, fmt.Errorf("migrate: decode legacy revision_proposal: %w", err)
	}

	// Recompute v2 structural ETC1 hashes (v1 used a different fingerprint format) to preserve suppression_key parity.
	if err := p.Seal(); err != nil {
		return nil, fmt.Errorf("migrate: seal proposal %s: %w", p.ProposalRevisionID, err)
	}
	if p.Acceptance != nil {
		p.Acceptance.ReviewedFingerprint = p.Fingerprint
	}
	suppKey := p.SuppressionKey()

	canonicalBytes, err := codec.MarshalCanonical(p)
	if err != nil {
		return nil, fmt.Errorf("migrate: marshal canonical proposal %s: %w", p.ProposalRevisionID, err)
	}

	out := &convertedProposal{
		Proposal:       p,
		CanonicalJSON:  string(canonicalBytes),
		SuppressionKey: suppKey,
	}
	if p.Acceptance != nil && p.Acceptance.AuthorityBasis.Kind != "" {
		k := string(p.Acceptance.AuthorityBasis.Kind)
		out.AcceptanceAuthority = &k
	}
	extractProposalScope(&p, out)
	return out, nil
}

func extractProposalScope(p *model.RevisionProposal, out *convertedProposal) {
	var scope *model.Scope
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		if p.Payload.Atom != nil {
			if p.Payload.Atom.Draft != nil {
				s := p.Payload.Atom.Draft.Scope
				scope = &s
			} else if len(p.Payload.Atom.Drafts) > 0 {
				s := p.Payload.Atom.Drafts[0].Scope
				scope = &s
			}
		}
	case model.ProposalTargetProcedure:
		if p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
			s := p.Payload.Procedure.Draft.Scope
			scope = &s
		}
	case model.ProposalTargetCoreMembership:
		if p.Payload.CoreMembership != nil {
			s := p.Payload.CoreMembership.ScopeIdentity.AsScope()
			scope = &s
		}
	}
	if scope == nil && p.Acceptance != nil && p.Acceptance.AuthorityBasis.Intent != nil {
		if p.Acceptance.AuthorityBasis.Intent.DeprecatedAtomScope != nil {
			s := *p.Acceptance.AuthorityBasis.Intent.DeprecatedAtomScope
			scope = &s
		} else if p.Acceptance.AuthorityBasis.Intent.DeprecatedProcedureScope != nil {
			s := *p.Acceptance.AuthorityBasis.Intent.DeprecatedProcedureScope
			scope = &s
		}
	}
	if scope == nil {
		return
	}
	sk := string(scope.Kind)
	out.ScopeKind = &sk
	if scope.RepositoryID != "" {
		r := scope.RepositoryID.String()
		out.RepositoryID = &r
	}
	if scope.WorktreeID != "" {
		w := scope.WorktreeID.String()
		out.WorktreeID = &w
	}
	if scope.TaskID != "" {
		t := scope.TaskID.String()
		out.TaskID = &t
	}
}

func normalizeLegacyProposalJSON(raw json.RawMessage) ([]byte, error) {
	obj, err := unmarshalJSONMapPreserveNumbers(raw)
	if err != nil {
		return nil, fmt.Errorf("migrate: parse legacy proposal json: %w", err)
	}
	if payloadMap, ok := obj["payload"].(map[string]any); ok {
		if kind, _ := payloadMap["kind"].(string); kind == "procedure" {
			if valMap, ok := payloadMap["value"].(map[string]any); ok {
				if draftMap, ok := valMap["draft"].(map[string]any); ok {
					normalizeLegacyScopeMap(draftMap["scope"])
				}
			}
		}
	}
	if accMap, ok := obj["acceptance"].(map[string]any); ok {
		if basisMap, ok := accMap["authority_basis"].(map[string]any); ok {
			if intentMap, ok := basisMap["intent"].(map[string]any); ok {
				delete(intentMap, "procedure_coverage")
				normalizeLegacyScopeMap(intentMap["deprecated_procedure_scope"])
			}
		}
	}
	return codec.MarshalCanonical(obj)
}

func normalizeLegacyScopeMap(v any) {
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	if rid, exists := m["repository_id"]; exists {
		if _, hasNew := m["repository_instance_id"]; !hasNew {
			m["repository_instance_id"] = rid
		}
		delete(m, "repository_id")
	}
	if wid, exists := m["worktree_id"]; exists {
		if _, hasNew := m["worktree_instance_id"]; !hasNew {
			m["worktree_instance_id"] = wid
		}
		delete(m, "worktree_id")
	}
}
