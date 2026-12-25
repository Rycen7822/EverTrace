package procedure

import (
	"slices"

	"evertrace/internal/model"
)

// CapabilityEvidenceLevel ranks observed usage proof for procedure coverage deduplication.
type CapabilityEvidenceLevel int

const (
	EvidenceLevelPresent CapabilityEvidenceLevel = iota
	EvidenceLevelRouted
	EvidenceLevelActionAligned
	EvidenceLevelOutcomeSupported
)

type CapabilityCoverageMatch struct {
	RevisionRef string
	Level       CapabilityEvidenceLevel
}

type CapabilityCoverageSummary struct {
	InventoryRefs    []model.JobID
	EquivalentAssets []CapabilityCoverageMatch
	Omissions        []string
	LikelyRedundant  bool
}

// VerifiedCoverage holds verified session/repository inventory coverage proof
// used to suppress duplicate procedure creation and upgrade incremental pitfalls to Replace.
type VerifiedCoverage struct {
	Summary           CapabilityCoverageSummary
	Frontier          uint64
	Draft             model.ProcedureDraft
	SourceRefs        []string
	IncrementalTarget *IncrementalTarget
}

type IncrementalTarget struct {
	ProcedureID model.ProcedureID
	RevisionID  model.RevisionID
}

// EquivalentProcedureContract reports whether two procedure drafts express the same
// operational contract (ignoring authored title/summary/evidence metadata).
func EquivalentProcedureContract(a, b model.ProcedureDraft) bool {
	return a.Scope == b.Scope &&
		a.Kind == b.Kind &&
		a.When.Equal(b.When) &&
		a.ConditionIRVersion == b.ConditionIRVersion &&
		a.ApplicabilityExpr.Equal(b.ApplicabilityExpr) &&
		a.AvoidExpr.Equal(b.AvoidExpr) &&
		a.CompletionExpr.Equal(b.CompletionExpr) &&
		equalStageAlignment(a.StageAlignment, b.StageAlignment) &&
		a.Actions.Equal(b.Actions) &&
		a.Done.Equal(b.Done) &&
		slices.Equal(a.Pitfalls, b.Pitfalls)
}

// ExtendsProcedureBoundaries reports whether candidate matches existing in every
// operational field while strictly extending pitfalls.
func ExtendsProcedureBoundaries(existing, candidate model.ProcedureDraft) bool {
	if existing.Scope != candidate.Scope ||
		existing.Kind != candidate.Kind ||
		!existing.When.Equal(candidate.When) ||
		existing.ConditionIRVersion != candidate.ConditionIRVersion ||
		!existing.ApplicabilityExpr.Equal(candidate.ApplicabilityExpr) ||
		!existing.AvoidExpr.Equal(candidate.AvoidExpr) ||
		!existing.CompletionExpr.Equal(candidate.CompletionExpr) ||
		!equalStageAlignment(existing.StageAlignment, candidate.StageAlignment) ||
		!existing.Actions.Equal(candidate.Actions) ||
		!existing.Done.Equal(candidate.Done) {
		return false
	}
	if len(candidate.Pitfalls) <= len(existing.Pitfalls) {
		return false
	}
	for _, p := range existing.Pitfalls {
		if !slices.Contains(candidate.Pitfalls, p) {
			return false
		}
	}
	return true
}

// SuppressesDuplicateCreate returns true if an equivalent procedure already has OutcomeSupported evidence.
func (v VerifiedCoverage) SuppressesDuplicateCreate() bool {
	for _, m := range v.Summary.EquivalentAssets {
		if m.Level == EvidenceLevelOutcomeSupported {
			return true
		}
	}
	return false
}

// ApplyIncrementalBoundary rewrites a Create candidate into Replace targeting IncrementalTarget.
func (v VerifiedCoverage) ApplyIncrementalBoundary(cand *model.SemanticCandidate) bool {
	if v.IncrementalTarget == nil || cand == nil ||
		cand.Kind != model.CandidateKindProcedureProposal ||
		cand.ProcedurePayload == nil ||
		cand.ProcedurePayload.Operation != model.ProposalOpCreate ||
		cand.ProcedurePayload.Draft == nil ||
		!cand.ProcedurePayload.Draft.Equal(v.Draft) {
		return false
	}
	procID := v.IncrementalTarget.ProcedureID
	revID := v.IncrementalTarget.RevisionID
	cand.TargetProcID = &procID
	cand.BaseRevisionID = &revID
	cand.ProcedurePayload.Operation = model.ProposalOpReplace
	return true
}

// PermitsAutoFull checks that verified coverage permits auto_eligible_full acceptance.
func (v VerifiedCoverage) PermitsAutoFull(frontier uint64, draft model.ProcedureDraft, sourceRefs []string) bool {
	return v.Frontier == frontier &&
		v.Draft.Equal(draft) &&
		slices.Equal(v.SourceRefs, sourceRefs) &&
		len(v.Summary.InventoryRefs) > 0 &&
		len(v.Summary.Omissions) == 0 &&
		len(v.Summary.EquivalentAssets) == 0 &&
		v.IncrementalTarget == nil &&
		!v.Summary.LikelyRedundant
}

func equalStageAlignment(a, b *model.ProcedureStageAlignment) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}
