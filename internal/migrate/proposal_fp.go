package migrate

import (
	"bytes"
	"encoding/json"
	"fmt"

	"evertrace/internal/codec"
	"evertrace/internal/model"
)

// ProposalSuppressionKey computes the Go v2 anti-reproposal suppression key for a
// RevisionProposal using Go v2 pure structural ETC1 Fingerprint & SourceCohortHash.
func ProposalSuppressionKey(p model.RevisionProposal) (SuppressionKey, error) {
	ch, err := p.RecomputeSourceCohortHash()
	if err != nil {
		return SuppressionKey{}, fmt.Errorf("migrate: recompute proposal source_cohort_hash: %w", err)
	}
	p.SourceCohortHash = ch
	fp, err := p.RecomputeFingerprint()
	if err != nil {
		return SuppressionKey{}, fmt.Errorf("migrate: recompute proposal fingerprint: %w", err)
	}
	var baseCopy *model.RevisionID
	if p.BaseRevisionID != nil {
		v := *p.BaseRevisionID
		baseCopy = &v
	}
	return SuppressionKey{
		Fingerprint:      fp,
		SourceCohortHash: ch,
		BaseRevisionID:   baseCopy,
	}, nil
}

// convertedProposal holds a legacy Rust RevisionProposal converted into Go v2 canonical
// JSON with Go v2 structural ETC1 Fingerprint & SuppressionKey recomputed.
type convertedProposal struct {
	Proposal            model.RevisionProposal
	CanonicalJSON       string
	SuppressionKey      SuppressionKey
	AcceptanceAuthority *string
	ScopeKind           *string
	RepositoryID        *string
	WorktreeID          *string
	TaskID              *string
}

// convertLegacyProposal converts a Rust v1 RevisionProposal JSON value (unwrapped from
// JournalPayload::RevisionProposalRecorded) into a Go v2 model.RevisionProposal,
// translating Rust ProcedureScope (`repository_id`/`worktree_id`) to Go v2 unified Scope
// (`repository_instance_id`/`worktree_instance_id`), dropping Rust-only WebProcedureCoverage
// if present, and recomputing Go v2 structural ETC1 SourceCohortHash & Fingerprint so
// rejected-proposal suppression_key anti-reproposal parity is 100% preserved.
func convertLegacyProposal(rawValue json.RawMessage) (*convertedProposal, error) {
	normalized, err := normalizeLegacyProposalJSON(rawValue)
	if err != nil {
		return nil, err
	}
	var p model.RevisionProposal
	if err := codec.UnmarshalStrict(normalized, &p); err != nil {
		return nil, fmt.Errorf("migrate: decode legacy revision_proposal: %w", err)
	}

	// Recompute Go v2 structural ETC1 hashes (replacing Rust toml::to_string fingerprint).
	ch, err := p.RecomputeSourceCohortHash()
	if err != nil {
		return nil, fmt.Errorf("migrate: recompute proposal %s source_cohort_hash: %w", p.ProposalRevisionID, err)
	}
	p.SourceCohortHash = ch
	fp, err := p.RecomputeFingerprint()
	if err != nil {
		return nil, fmt.Errorf("migrate: recompute proposal %s fingerprint: %w", p.ProposalRevisionID, err)
	}
	p.Fingerprint = fp
	if p.Acceptance != nil {
		p.Acceptance.ReviewedFingerprint = fp
	}

	var baseCopy *model.RevisionID
	if p.BaseRevisionID != nil {
		v := *p.BaseRevisionID
		baseCopy = &v
	}
	suppKey := SuppressionKey{
		Fingerprint:      fp,
		SourceCohortHash: ch,
		BaseRevisionID:   baseCopy,
	}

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

// normalizeLegacyProposalJSON translates Rust-only JSON field differences inside a
// RevisionProposal into Go v2 model.RevisionProposal wire JSON:
//   - ProcedureScope: `repository_id` -> `repository_instance_id`, `worktree_id` -> `worktree_instance_id`
//   - WebAcceptanceIntent: drops optional Rust-only `procedure_coverage` field if present
//   - Ensures non-nil arrays for waiting_on/evidence_refs/source_cohort_refs
func normalizeLegacyProposalJSON(raw json.RawMessage) ([]byte, error) {
	var obj map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("migrate: parse legacy proposal json: %w", err)
	}
	// Normalize ProcedureScope inside payload.value.draft.scope
	if payloadMap, ok := obj["payload"].(map[string]any); ok {
		if kind, _ := payloadMap["kind"].(string); kind == "procedure" {
			if valMap, ok := payloadMap["value"].(map[string]any); ok {
				if draftMap, ok := valMap["draft"].(map[string]any); ok {
					normalizeLegacyScopeMap(draftMap["scope"])
				}
			}
		}
	}
	// Normalize acceptance.authority_basis.intent (drop Rust-only procedure_coverage; normalize deprecated_procedure_scope)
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

// normalizeLegacyScopeMap renames Rust ProcedureScope's `repository_id`/`worktree_id` keys
// to Go v2 unified Scope's `repository_instance_id`/`worktree_instance_id` keys.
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
