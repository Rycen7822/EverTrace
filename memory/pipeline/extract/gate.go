package extract

import (
	"context"
	"slices"

	"evertrace/core/model"
	"evertrace/storage/store"
)

type AccessCheckInput struct {
	RepoIDs     []model.RepositoryID
	WorktreeIDs []model.WorktreeID
	DBRefs      []string
	AdmitRefs   []string
}

func RepoAllowedSQL(col string) string {
	return `NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = ` + col + `) ` +
		`AND NOT EXISTS (SELECT 1 FROM repositories r WHERE r.repository_id = ` + col +
		` AND (r.user_disabled = 1 OR r.trust_revoked = 1))`
}

func NullableRepoAllowedSQL(col string) string {
	return `(` + col + ` IS NULL OR (` + RepoAllowedSQL(col) + `))`
}

func NullableWorktreeAllowedSQL(col string) string {
	return `(` + col + ` IS NULL OR (` +
		`NOT EXISTS (SELECT 1 FROM worktrees w JOIN scope_purges sp ON sp.repository_id = w.repository_id WHERE w.worktree_id = ` + col + `) ` +
		`AND NOT EXISTS (SELECT 1 FROM worktrees w JOIN repositories r ON r.repository_id = w.repository_id WHERE w.worktree_id = ` + col +
		` AND (r.user_disabled = 1 OR r.trust_revoked = 1))))`
}

func IsRepositoryBlocked(r store.Reader, repoID model.RepositoryID) (bool, error) {
	if repoID == "" {
		return true, nil
	}
	return store.IsRepositoryBlocked(r, repoID.String())
}

func CollectDigestSourceRefs(ep model.WorkEpisode, d model.SemanticDigest) []string {
	refs := make([]string, 0, len(d.SelectedDirectRefs)+len(ep.SourceObservationRefs)+8)
	refs = append(refs, d.SelectedDirectRefs...)
	for _, obs := range ep.SourceObservationRefs {
		refs = append(refs, obs.String())
	}
	for _, list := range [][]model.SemanticStructuredDelta{
		d.Application.ProgressDelta,
		d.Application.DecisionDelta,
		d.Application.FailedRoutes,
		d.Application.OutcomeDelta,
		d.Application.ResolvedItems,
		d.Application.OpenLoops,
	} {
		for _, delta := range list {
			refs = append(refs, delta.DirectRefs...)
		}
	}
	for _, cand := range d.Application.Candidates {
		if cand.AtomPayload != nil {
			refs = appendAtomPayloadRefs(refs, cand.AtomPayload)
		}
	}
	return SortedUniqueStrings(refs)
}

func appendAtomDraftRefs(dst []string, draft *model.AtomDraft) []string {
	if draft == nil {
		return dst
	}
	for _, obs := range draft.SourceObservationRefs {
		dst = append(dst, obs.String())
	}
	dst = append(dst, draft.EvidenceRefs...)
	for _, rev := range draft.SupersedesRevisionRefs {
		dst = append(dst, rev.String())
	}
	for _, rev := range draft.SupportsRevisionRefs {
		dst = append(dst, rev.String())
	}
	for _, rev := range draft.ContradictsRevisionRefs {
		dst = append(dst, rev.String())
	}
	return dst
}

func appendAtomPayloadRefs(dst []string, pl *model.AtomProposalPayload) []string {
	if pl == nil {
		return dst
	}
	dst = appendAtomDraftRefs(dst, pl.Draft)
	for i := range pl.Drafts {
		dst = appendAtomDraftRefs(dst, &pl.Drafts[i])
	}
	for _, rev := range pl.MergedRevisionRefs {
		dst = append(dst, rev.String())
	}
	return dst
}

func appendProcedureDraftRefs(dst []string, draft *model.ProcedureDraft) []string {
	if draft == nil {
		return dst
	}
	dst = append(dst, draft.EvidenceRefs...)
	for _, rev := range draft.SupportRevisionRefs {
		dst = append(dst, rev.String())
	}
	return dst
}

func appendProcedurePayloadRefs(dst []string, pl *model.ProcedureProposalPayload) []string {
	if pl == nil {
		return dst
	}
	dst = appendProcedureDraftRefs(dst, pl.Draft)
	for _, rev := range pl.MergedRevisionRefs {
		dst = append(dst, rev.String())
	}
	return dst
}

func CollectAtomRefs(atom model.Atom) []string {
	refs := make([]string, 0, len(atom.SourceObservationRefs)+len(atom.EvidenceRefs)+4)
	refs = append(refs, atom.AtomID.String(), atom.RevisionID.String())
	if atom.Scope.WorktreeID != "" {
		refs = append(refs, atom.Scope.WorktreeID.String())
	}
	for _, obs := range atom.SourceObservationRefs {
		refs = append(refs, obs.String())
	}
	refs = append(refs, atom.EvidenceRefs...)
	for _, rev := range atom.SupersedesRevisionRefs {
		refs = append(refs, rev.String())
	}
	for _, rev := range atom.SupportsRevisionRefs {
		refs = append(refs, rev.String())
	}
	for _, rev := range atom.ContradictsRevisionRefs {
		refs = append(refs, rev.String())
	}
	return SortedUniqueStrings(refs)
}

func CollectProcedureRefs(proc model.ProcedureRevision) []string {
	refs := make([]string, 0, len(proc.Draft.EvidenceRefs)+len(proc.Draft.SupportRevisionRefs)+4)
	refs = append(refs, proc.ProcedureID.String(), proc.RevisionID.String())
	if proc.Draft.Scope.WorktreeID != "" {
		refs = append(refs, proc.Draft.Scope.WorktreeID.String())
	}
	refs = appendProcedureDraftRefs(refs, &proc.Draft)
	return SortedUniqueStrings(refs)
}

func CollectProposalRefs(prop model.RevisionProposal) []string {
	refs := make([]string, 0, len(prop.SourceCohortRefs)+len(prop.EvidenceRefs)+8)
	refs = append(refs, prop.SourceCohortRefs...)
	refs = append(refs, prop.EvidenceRefs...)
	if prop.TargetID != nil {
		refs = append(refs, prop.TargetID.String())
	}
	if prop.BaseRevisionID != nil {
		refs = append(refs, prop.BaseRevisionID.String())
	}
	if prop.Payload.Atom != nil {
		refs = appendAtomPayloadRefs(refs, prop.Payload.Atom)
		if prop.Payload.Atom.Draft != nil && prop.Payload.Atom.Draft.Scope.WorktreeID != "" {
			refs = append(refs, prop.Payload.Atom.Draft.Scope.WorktreeID.String())
		}
	}
	if prop.Payload.Procedure != nil {
		refs = appendProcedurePayloadRefs(refs, prop.Payload.Procedure)
		if prop.Payload.Procedure.Draft != nil && prop.Payload.Procedure.Draft.Scope.WorktreeID != "" {
			refs = append(refs, prop.Payload.Procedure.Draft.Scope.WorktreeID.String())
		}
	}
	return SortedUniqueStrings(refs)
}

func CollectCandidateRefs(entry CandidateEntry) []string {
	switch entry.Target.Kind {
	case CandidateTargetActiveAtom:
		if entry.Target.Atom != nil {
			return CollectAtomRefs(*entry.Target.Atom)
		}
	case CandidateTargetPendingProposal:
		if entry.Target.Proposal != nil {
			return CollectProposalRefs(*entry.Target.Proposal)
		}
	}
	return nil
}

func DigestAccessInput(ep model.WorkEpisode, d model.SemanticDigest) AccessCheckInput {
	repos := make([]model.RepositoryID, 0, 2)
	if ep.RepositoryInstanceID != nil {
		repos = append(repos, *ep.RepositoryInstanceID)
	}
	if d.RepositoryID != nil && !slices.Contains(repos, *d.RepositoryID) {
		repos = append(repos, *d.RepositoryID)
	}
	wts := make([]model.WorktreeID, 0, 2)
	if ep.WorktreeInstanceID != nil {
		wts = append(wts, *ep.WorktreeInstanceID)
	}
	if d.WorktreeID != nil && !slices.Contains(wts, *d.WorktreeID) {
		wts = append(wts, *d.WorktreeID)
	}
	refs := CollectDigestSourceRefs(ep, d)
	return AccessCheckInput{
		RepoIDs:     repos,
		WorktreeIDs: wts,
		DBRefs:      refs,
		AdmitRefs:   refs,
	}
}

func DigestBlockedInDB(r store.Reader, ep model.WorkEpisode, d model.SemanticDigest) (bool, error) {
	return AccessBlockedInDB(r, DigestAccessInput(ep, d))
}

func AccessBlockedInDB(r store.Reader, in AccessCheckInput) (bool, error) {
	checkedRepos := make(map[string]struct{}, len(in.RepoIDs)+2)
	repoKeys := make([]string, 0, len(in.RepoIDs)+len(in.WorktreeIDs))
	for _, repoID := range in.RepoIDs {
		if repoID == "" {
			return true, nil
		}
		key := repoID.String()
		if _, done := checkedRepos[key]; !done {
			checkedRepos[key] = struct{}{}
			repoKeys = append(repoKeys, key)
		}
	}
	if len(in.WorktreeIDs) > 0 {
		wtStrings := make([]string, 0, len(in.WorktreeIDs))
		for _, wt := range in.WorktreeIDs {
			wtStrings = append(wtStrings, wt.String())
		}
		wtRepos, err := store.ResolveWorktreeReposBatch(r.Context(), r, wtStrings)
		if err != nil {
			return false, err
		}
		for _, repos := range wtRepos {
			for _, repoKey := range repos {
				if _, done := checkedRepos[repoKey]; !done {
					checkedRepos[repoKey] = struct{}{}
					repoKeys = append(repoKeys, repoKey)
				}
			}
		}
	}
	if len(repoKeys) > 0 {
		blocked, err := store.AnyRepositoryBlocked(r, repoKeys)
		if err != nil || blocked {
			return blocked, err
		}
	}
	cl, err := store.ResolveSourceRefsClosure(r.Context(), r, in.DBRefs)
	if err != nil {
		return false, err
	}
	return cl.Blocked, nil
}

func RefsBlockedInDB(r store.Reader, repoID *model.RepositoryID, refs []string) (bool, error) {
	if repoID != nil {
		blocked, err := IsRepositoryBlocked(r, *repoID)
		if err != nil || blocked {
			return blocked, err
		}
	}
	cl, err := store.ResolveSourceRefsClosure(r.Context(), r, refs)
	if err != nil {
		return false, err
	}
	return cl.Blocked, nil
}

func CheckAccess(
	ctx context.Context,
	st *store.Store,
	in AccessCheckInput,
	admit RefsAdmissionFunc,
) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var blocked bool
	if err := st.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var txErr error
		blocked, txErr = AccessBlockedInDB(rx, in)
		return txErr
	}); err != nil {
		return err
	}
	if blocked {
		return ErrBaseConflict
	}
	return CheckRefsChunked(ctx, in.AdmitRefs, admit)
}
