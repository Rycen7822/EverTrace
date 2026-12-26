package procedure

import (
	"slices"

	"evertrace/core/model"
)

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

func (v VerifiedCoverage) SuppressesDuplicateCreate() bool {
	for _, m := range v.Summary.EquivalentAssets {
		if m.Level == EvidenceLevelOutcomeSupported {
			return true
		}
	}
	return false
}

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

func equalStageAlignment(a, b *model.ProcedureStageAlignment) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}
