package dream

import (
	"slices"

	"evertrace/core/model"
)

type deletionAdmissionKind uint8

const (
	deletionClear deletionAdmissionKind = iota
	deletionHistoricalConflict
	deletionFixedSuppression
)

func classifyProposalDeletion(snap *repoSnapshot, proposal model.RevisionProposal) deletionAdmissionKind {
	if snap == nil || !snap.HasDeletions() {
		return deletionClear
	}

	if proposal.TargetID != nil {
		if _, del := snap.DeletedTargets[string(proposal.TargetKind)+":"+proposal.TargetID.String()]; del {
			return deletionFixedSuppression
		}
	}
	if proposal.BaseRevisionID != nil {
		if _, del := snap.DeletedExactRevs[*proposal.BaseRevisionID]; del {
			return deletionFixedSuppression
		}
	}
	if proposal.Payload.Kind == model.ProposalTargetAtom && proposal.Payload.Atom != nil {
		pl := proposal.Payload.Atom
		for _, rev := range pl.MergedRevisionRefs {
			if _, del := snap.DeletedExactRevs[rev]; del {
				return deletionFixedSuppression
			}
		}
		if pl.Draft != nil {
			relRevs := slices.Concat(
				pl.Draft.SupersedesRevisionRefs,
				pl.Draft.SupportsRevisionRefs,
				pl.Draft.ContradictsRevisionRefs,
				pl.Draft.Value.CriticalRevisionRefs,
			)
			for _, rev := range relRevs {
				if _, del := snap.DeletedExactRevs[rev]; del {
					return deletionFixedSuppression
				}
			}
		}
	}
	if proposal.Payload.Kind == model.ProposalTargetProcedure && proposal.Payload.Procedure != nil {
		pl := proposal.Payload.Procedure
		for _, rev := range pl.MergedRevisionRefs {
			if _, del := snap.DeletedExactRevs[rev]; del {
				return deletionFixedSuppression
			}
		}
		if pl.Draft != nil {
			for _, rev := range pl.Draft.SupportRevisionRefs {
				if _, del := snap.DeletedExactRevs[rev]; del {
					return deletionFixedSuppression
				}
			}
		}
	}

	checkRefSuppressed := func(ref string) bool {
		if obsID, ok := snap.ResolveDirectObsRef(ref); ok {
			if snap.IsObsSuppressed(obsID) {
				return true
			}
		}
		if rev, err := model.ParseRevisionID(ref); err == nil {
			if _, del := snap.DeletedExactRevs[rev]; del {
				return true
			}
		}
		return false
	}
	allSourceRefs := make([]string, 0, len(proposal.SourceCohortRefs)+len(proposal.EvidenceRefs))
	allSourceRefs = append(allSourceRefs, proposal.SourceCohortRefs...)
	allSourceRefs = append(allSourceRefs, proposal.EvidenceRefs...)
	if proposal.Payload.Kind == model.ProposalTargetAtom && proposal.Payload.Atom != nil && proposal.Payload.Atom.Draft != nil {
		for _, obs := range proposal.Payload.Atom.Draft.SourceObservationRefs {
			allSourceRefs = append(allSourceRefs, obs.String())
		}
		allSourceRefs = append(allSourceRefs, proposal.Payload.Atom.Draft.EvidenceRefs...)
	}
	if proposal.Payload.Kind == model.ProposalTargetProcedure && proposal.Payload.Procedure != nil && proposal.Payload.Procedure.Draft != nil {
		allSourceRefs = append(allSourceRefs, proposal.Payload.Procedure.Draft.EvidenceRefs...)
	}
	for _, ref := range allSourceRefs {
		if checkRefSuppressed(ref) {
			return deletionFixedSuppression
		}
	}

	family, guards, ok, err := model.DeriveProposalDeletionGuards(proposal)
	if err != nil {
		return deletionFixedSuppression
	}
	if !ok {
		return deletionClear
	}

	var draftSourceGuardHash string
	if proposal.Payload.Kind == model.ProposalTargetAtom &&
		proposal.Payload.Atom != nil &&
		proposal.Payload.Atom.Draft != nil &&
		len(proposal.Payload.Atom.Draft.SourceObservationRefs) > 0 {
		d := proposal.Payload.Atom.Draft
		obsCohort := make([]string, len(d.SourceObservationRefs))
		for i, o := range d.SourceObservationRefs {
			obsCohort[i] = o.String()
		}
		if dg, dgErr := model.DeriveAtomDeletionGuards(
			model.AtomID("atom:01900000-0000-7000-8000-000000000000"),
			d.Kind, d.Value, d.Scope, obsCohort,
		); dgErr == nil {
			draftSourceGuardHash = dg.SourceDerivationGuardHash
		}
	}

	hasConflict := false
	for _, del := range snap.Deletions {
		if del.TargetKind != family {
			continue
		}
		if guards.SemanticKindHash != del.SemanticKindHash || guards.ScopeIdentityHash != del.ScopeIdentityHash {
			continue
		}
		if guards.CanonicalPayloadHash == del.CanonicalPayloadHash ||
			guards.SourceDerivationGuardHash == del.SourceDerivationGuardHash ||
			(draftSourceGuardHash != "" && draftSourceGuardHash == del.SourceDerivationGuardHash) {
			return deletionFixedSuppression
		}
		hasConflict = true
	}
	if hasConflict {
		return deletionHistoricalConflict
	}
	return deletionClear
}

func proposalAllCitedRefs(p model.RevisionProposal) []string {
	refs := make([]string, 0, len(p.EvidenceRefs)+len(p.SourceCohortRefs)+4)
	refs = append(refs, p.EvidenceRefs...)
	refs = append(refs, p.SourceCohortRefs...)
	if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
		for _, obs := range p.Payload.Atom.Draft.SourceObservationRefs {
			refs = append(refs, obs.String())
		}
		refs = append(refs, p.Payload.Atom.Draft.EvidenceRefs...)
	}
	if p.Payload.Kind == model.ProposalTargetProcedure && p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
		refs = append(refs, p.Payload.Procedure.Draft.EvidenceRefs...)
	}
	return refs
}

func atomAllCitedRefs(a model.Atom) []string {
	refs := make([]string, 0, len(a.SourceObservationRefs)+len(a.EvidenceRefs))
	for _, obs := range a.SourceObservationRefs {
		refs = append(refs, obs.String())
	}
	refs = append(refs, a.EvidenceRefs...)
	return refs
}

func procAllCitedRefs(pr model.ProcedureRevision) []string {
	return pr.Draft.EvidenceRefs
}

func areCitedRefsExfilBlocked(snap *repoSnapshot, refs []string) bool {
	if snap == nil {
		return true
	}
	hasDigestRef := false
	hasCleanDigest := false
	hasNonDigestRef := false
	for _, r := range refs {
		if r == "" {
			continue
		}
		if snap.IsDirectRefExfilBlocked(r) {
			return true
		}
		if digID, err := model.ParseSemanticDigestID(r); err == nil {
			hasDigestRef = true
			if snap.IsDigestSecondaryBlocked(digID) {
				return true
			}
			if entry, ok := snap.Digests[digID]; ok && !DigestHasSuppressedDirectRef(snap, entry.Digest) {
				hasCleanDigest = true
			}
			continue
		}
		hasNonDigestRef = true
	}
	return hasDigestRef && !hasNonDigestRef && !hasCleanDigest
}

func atomMatchesObjectDeletionGuards(snap *repoSnapshot, a model.Atom) bool {
	cohort := make([]string, 0, len(a.SourceObservationRefs))
	for _, obs := range a.SourceObservationRefs {
		cohort = append(cohort, obs.String())
	}
	guards, err := model.DeriveAtomDeletionGuards(a.AtomID, a.Kind, a.Value, a.Scope, cohort)
	if err != nil {
		return false
	}
	for _, del := range snap.Deletions {
		if del.TargetKind != "atom" {
			continue
		}
		if guards.SemanticKindHash != del.SemanticKindHash || guards.ScopeIdentityHash != del.ScopeIdentityHash {
			continue
		}
		if guards.CanonicalPayloadHash == del.CanonicalPayloadHash {
			return true
		}
		if len(cohort) > 0 && guards.SourceDerivationGuardHash == del.SourceDerivationGuardHash {
			return true
		}
	}
	return false
}

func procMatchesObjectDeletionGuards(snap *repoSnapshot, pr model.ProcedureRevision) bool {
	guards, err := model.DeriveProcedureDeletionGuards(pr.ProcedureID, pr.Draft, pr.Draft.EvidenceRefs)
	if err != nil {
		return false
	}
	for _, del := range snap.Deletions {
		if del.TargetKind != "procedure" {
			continue
		}
		if guards.SemanticKindHash != del.SemanticKindHash || guards.ScopeIdentityHash != del.ScopeIdentityHash {
			continue
		}
		if guards.CanonicalPayloadHash == del.CanonicalPayloadHash {
			return true
		}
		if len(pr.Draft.EvidenceRefs) > 0 && guards.SourceDerivationGuardHash == del.SourceDerivationGuardHash {
			return true
		}
	}
	return false
}

func isProposalExfilBlocked(snap *repoSnapshot, p model.RevisionProposal) bool {
	if snap == nil || snap.RepoBlocked {
		return true
	}
	if sc, ok := proposalResolvedScope(snap, p); ok && snap.IsScopeBlocked(sc) {
		return true
	}
	if classifyProposalDeletion(snap, p) == deletionFixedSuppression {
		return true
	}
	if p.TargetID != nil {
		if _, sup := snap.SuppressedTargets[string(p.TargetKind)+":"+p.TargetID.String()]; sup {
			return true
		}
	}
	if p.BaseRevisionID != nil {
		if baseAtom, ok := snap.AtomRevisions[*p.BaseRevisionID]; ok && isAtomExfilBlocked(snap, baseAtom) {
			return true
		}
		if baseProc, ok := snap.AllProcRevisions[*p.BaseRevisionID]; ok && isProcExfilBlocked(snap, baseProc) {
			return true
		}
	}
	if p.Payload.Kind == model.ProposalTargetAtom && p.Payload.Atom != nil {
		for _, rev := range p.Payload.Atom.MergedRevisionRefs {
			if a, ok := snap.AtomRevisions[rev]; ok && isAtomExfilBlocked(snap, a) {
				return true
			}
		}
	}
	if p.Payload.Kind == model.ProposalTargetProcedure && p.Payload.Procedure != nil {
		for _, rev := range p.Payload.Procedure.MergedRevisionRefs {
			if pr, ok := snap.AllProcRevisions[rev]; ok && isProcExfilBlocked(snap, pr) {
				return true
			}
		}
	}
	return areCitedRefsExfilBlocked(snap, proposalAllCitedRefs(p))
}

func isAtomExfilBlocked(snap *repoSnapshot, a model.Atom) bool {
	if snap == nil || snap.RepoBlocked {
		return true
	}
	if snap.IsScopeBlocked(a.Scope) {
		return true
	}
	if _, del := snap.DeletedTargets["atom:"+a.AtomID.String()]; del {
		return true
	}
	if _, sup := snap.SuppressedTargets["atom:"+a.AtomID.String()]; sup {
		return true
	}
	if _, del := snap.DeletedExactRevs[a.RevisionID]; del {
		return true
	}
	if a.ParentRevisionID != nil {
		if _, del := snap.DeletedExactRevs[*a.ParentRevisionID]; del {
			return true
		}
	}
	relRevs := slices.Concat(
		a.SupersedesRevisionRefs,
		a.SupportsRevisionRefs,
		a.ContradictsRevisionRefs,
		a.Value.CriticalRevisionRefs,
	)
	for _, rev := range relRevs {
		if _, del := snap.DeletedExactRevs[rev]; del {
			return true
		}
	}
	if len(snap.Deletions) > 0 && atomMatchesObjectDeletionGuards(snap, a) {
		return true
	}
	return areCitedRefsExfilBlocked(snap, atomAllCitedRefs(a))
}

func isProcExfilBlocked(snap *repoSnapshot, pr model.ProcedureRevision) bool {
	if snap == nil || snap.RepoBlocked {
		return true
	}
	if snap.IsScopeBlocked(pr.Draft.Scope) {
		return true
	}
	if _, del := snap.DeletedTargets["procedure:"+pr.ProcedureID.String()]; del {
		return true
	}
	if _, sup := snap.SuppressedTargets["procedure:"+pr.ProcedureID.String()]; sup {
		return true
	}
	if _, del := snap.DeletedExactRevs[pr.RevisionID]; del {
		return true
	}
	if pr.ParentRevisionID != nil {
		if _, del := snap.DeletedExactRevs[*pr.ParentRevisionID]; del {
			return true
		}
	}
	for _, rev := range pr.Draft.SupportRevisionRefs {
		if _, del := snap.DeletedExactRevs[rev]; del {
			return true
		}
	}
	if len(snap.Deletions) > 0 && procMatchesObjectDeletionGuards(snap, pr) {
		return true
	}
	return areCitedRefsExfilBlocked(snap, procAllCitedRefs(pr))
}

func proposalResolvedScope(snap *repoSnapshot, p model.RevisionProposal) (model.Scope, bool) {
	switch p.Payload.Kind {
	case model.ProposalTargetAtom:
		if p.Payload.Atom != nil && p.Payload.Atom.Draft != nil {
			return p.Payload.Atom.Draft.Scope, true
		}
		if snap != nil && p.BaseRevisionID != nil {
			if base, ok := snap.AtomRevisions[*p.BaseRevisionID]; ok {
				return base.Scope, true
			}
		}
	case model.ProposalTargetProcedure:
		if p.Payload.Procedure != nil && p.Payload.Procedure.Draft != nil {
			return p.Payload.Procedure.Draft.Scope, true
		}
		if snap != nil && p.BaseRevisionID != nil {
			if base, ok := snap.AllProcRevisions[*p.BaseRevisionID]; ok {
				return base.Draft.Scope, true
			}
		}
	case model.ProposalTargetCoreMembership:
		if p.Payload.CoreMembership != nil {
			return p.Payload.CoreMembership.ScopeIdentity.AsScope(), true
		}
	}
	return model.Scope{}, false
}
