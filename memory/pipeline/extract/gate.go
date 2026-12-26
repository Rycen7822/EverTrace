package extract

import (
	"context"
	"encoding/json"
	"maps"
	"slices"

	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

type AccessCheckInput struct {
	RepoIDs     []model.RepositoryID
	WorktreeIDs []model.WorktreeID
	DBRefs      []string
	AdmitRefs   []string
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
		if cand.ProcedurePayload != nil {
			refs = appendProcedurePayloadRefs(refs, cand.ProcedurePayload)
		}
	}
	return sortedUniqueStrings(refs)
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
	return sortedUniqueStrings(refs)
}

func CollectProcedureRefs(proc model.ProcedureRevision) []string {
	refs := make([]string, 0, len(proc.Draft.EvidenceRefs)+len(proc.Draft.SupportRevisionRefs)+4)
	refs = append(refs, proc.ProcedureID.String(), proc.RevisionID.String())
	if proc.Draft.Scope.WorktreeID != "" {
		refs = append(refs, proc.Draft.Scope.WorktreeID.String())
	}
	refs = appendProcedureDraftRefs(refs, &proc.Draft)
	return sortedUniqueStrings(refs)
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
	return sortedUniqueStrings(refs)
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
	return refsBlockedInDBChecked(r, checkedRepos, in.DBRefs)
}

func RefsBlockedInDB(r store.Reader, repoID *model.RepositoryID, refs []string) (bool, error) {
	checkedRepos := make(map[string]struct{}, 2)
	if repoID != nil {
		blocked, err := IsRepositoryBlocked(r, *repoID)
		if err != nil || blocked {
			return blocked, err
		}
		checkedRepos[repoID.String()] = struct{}{}
	}
	return refsBlockedInDBChecked(r, checkedRepos, refs)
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

func isValidID[T any](ref string, parse func(string) (T, error)) bool {
	_, err := parse(ref)
	return err == nil
}

func refsBlockedInDBChecked(
	r store.Reader,
	checkedRepos map[string]struct{},
	refs []string,
) (bool, error) {
	if len(refs) == 0 {
		return false, nil
	}

	var (
		sourceRefs []string
		atomIDs    []string
		procIDs    []string
		coreIDs    []string
		propIDs    []string
		digestIDs  []string
		revSet     = make(map[string]struct{})
		wtSet      = make(map[string]struct{})
		repoSet    = make(map[string]struct{})
		taskSet    = make(map[string]struct{})
	)

	for _, ref := range refs {
		if ref == "" {
			continue
		}
		switch {
		case isValidID(ref, model.ParseSourceObservationID), isValidID(ref, model.ParseSourceReceiptID):
			sourceRefs = append(sourceRefs, ref)
		case isValidID(ref, model.ParseAtomID):
			atomIDs = append(atomIDs, ref)
		case isValidID(ref, model.ParseProcedureID):
			procIDs = append(procIDs, ref)
		case isValidID(ref, model.ParseCoreMembershipID):
			coreIDs = append(coreIDs, ref)
		case isValidID(ref, model.ParseRevisionProposalID):
			propIDs = append(propIDs, ref)
		case isValidID(ref, model.ParseSemanticDigestID):
			digestIDs = append(digestIDs, ref)
		case isValidID(ref, model.ParseRepositoryID):
			repoSet[ref] = struct{}{}
		case isValidID(ref, model.ParseWorktreeID):
			wtSet[ref] = struct{}{}
		case isValidID(ref, model.ParseRevisionID):
			revSet[ref] = struct{}{}
		}
	}

	if len(sourceRefs) > 0 {
		srcScope, err := store.InspectSourceRefsScope(r, sourceRefs, store.SourceRefsScopeOpts{})
		if err != nil {
			return false, err
		}
		if srcScope.Blocked {
			return true, nil
		}
		for _, rk := range srcScope.Repos {
			repoSet[rk] = struct{}{}
		}
		for _, wk := range srcScope.Worktrees {
			wtSet[wk] = struct{}{}
		}
		for _, tk := range srcScope.Tasks {
			taskSet[tk] = struct{}{}
		}
	}

	if len(propIDs) > 0 {
		propIDs = sortedUniqueStrings(propIDs)
		if err := collectProposalTargetsInDB(
			r, propIDs, &atomIDs, &procIDs, &coreIDs, revSet, repoSet, wtSet,
		); err != nil {
			return false, err
		}
	}

	checkDeleted := func(kind string, ids []string) (bool, error) {
		for _, id := range ids {
			del, err := store.IsObjectDeleted(r, kind, id)
			if err != nil || del {
				return del, err
			}
		}
		return false, nil
	}
	if len(atomIDs) > 0 {
		atomIDs = sortedUniqueStrings(atomIDs)
		if del, err := checkDeleted("atom", atomIDs); err != nil || del {
			return del, err
		}
		if err := collectTableScopesInDB(r, "atoms", "atom_id", atomIDs, repoSet, wtSet); err != nil {
			return false, err
		}
	}
	if len(procIDs) > 0 {
		procIDs = sortedUniqueStrings(procIDs)
		if del, err := checkDeleted("procedure", procIDs); err != nil || del {
			return del, err
		}
		if err := collectTableScopesInDB(r, "procedures", "procedure_id", procIDs, repoSet, wtSet); err != nil {
			return false, err
		}
	}
	if len(coreIDs) > 0 {
		coreIDs = sortedUniqueStrings(coreIDs)
		if del, err := checkDeleted("core_membership", coreIDs); err != nil || del {
			return del, err
		}
		if err := collectCoreMembershipScopesInDB(r, coreIDs, revSet, repoSet); err != nil {
			return false, err
		}
	}
	if len(digestIDs) > 0 {
		digestIDs = sortedUniqueStrings(digestIDs)
		if err := collectTableScopesInDB(
			r, "semantic_digests", "semantic_digest_id", digestIDs, repoSet, wtSet,
		); err != nil {
			return false, err
		}
	}

	if len(revSet) > 0 {
		del, err := anyRevisionDeletedInDB(r, revSet)
		if err != nil || del {
			return del, err
		}
		revList := slices.Sorted(maps.Keys(revSet))
		if err := collectTableScopesInDB(r, "atoms", "revision_id", revList, repoSet, wtSet); err != nil {
			return false, err
		}
		if err := collectTableScopesInDB(r, "procedures", "revision_id", revList, repoSet, wtSet); err != nil {
			return false, err
		}
	}

	if len(taskSet) > 0 {
		closures, err := store.ResolveTaskScopeClosures(r.Context(), r, slices.Sorted(maps.Keys(taskSet)))
		if err != nil {
			return false, err
		}
		for _, cl := range closures {
			for _, rk := range cl.Repos {
				repoSet[rk] = struct{}{}
			}
			for _, wk := range cl.Worktrees {
				wtSet[wk] = struct{}{}
			}
		}
	}
	if len(wtSet) > 0 {
		wtRepos, err := store.ResolveWorktreeReposBatch(r.Context(), r, slices.Sorted(maps.Keys(wtSet)))
		if err != nil {
			return false, err
		}
		for _, repos := range wtRepos {
			for _, rk := range repos {
				repoSet[rk] = struct{}{}
			}
		}
	}
	var unchecked []string
	for _, repoKey := range slices.Sorted(maps.Keys(repoSet)) {
		if _, done := checkedRepos[repoKey]; !done {
			checkedRepos[repoKey] = struct{}{}
			unchecked = append(unchecked, repoKey)
		}
	}
	if len(unchecked) > 0 {
		return store.AnyRepositoryBlocked(r, unchecked)
	}
	return false, nil
}

func collectProposalTargetsInDB(
	r store.Reader,
	propIDs []string,
	atomIDs, procIDs, coreIDs *[]string,
	revSet, repoSet, wtSet map[string]struct{},
) error {
	for start := 0; start < len(propIDs); start += AdmissionChunkSize {
		chunk := propIDs[start:min(start+AdmissionChunkSize, len(propIDs))]
		q := `SELECT target_kind, target_id, base_revision_id, repository_id, worktree_id ` +
			`FROM proposals WHERE proposal_id IN (` + sqlite.Placeholders(len(chunk)) + `)`
		if err := sqlite.ForEach(r.Conn(), q, func(stmt *sqlite3.Stmt) error {
			kind := stmt.ColumnText(0)
			if tid := sqlite.ScanNullText(stmt, 1); tid != nil && *tid != "" {
				switch kind {
				case "atom":
					*atomIDs = append(*atomIDs, *tid)
				case "procedure":
					*procIDs = append(*procIDs, *tid)
				case "core_membership":
					*coreIDs = append(*coreIDs, *tid)
				}
			}
			if base := sqlite.ScanNullText(stmt, 2); base != nil && *base != "" {
				revSet[*base] = struct{}{}
			}
			if rp := sqlite.ScanNullText(stmt, 3); rp != nil && *rp != "" {
				repoSet[*rp] = struct{}{}
			}
			if wt := sqlite.ScanNullText(stmt, 4); wt != nil && *wt != "" {
				wtSet[*wt] = struct{}{}
			}
			return nil
		}, stringsToAny(chunk)...); err != nil {
			return err
		}
	}
	return nil
}

func collectCoreMembershipScopesInDB(
	r store.Reader,
	coreIDs []string,
	revSet, repoSet map[string]struct{},
) error {
	for start := 0; start < len(coreIDs); start += AdmissionChunkSize {
		chunk := coreIDs[start:min(start+AdmissionChunkSize, len(coreIDs))]
		q := `SELECT repository_id, atom_revision_id FROM core_memberships ` +
			`WHERE core_membership_id IN (` + sqlite.Placeholders(len(chunk)) + `)`
		if err := sqlite.ForEach(r.Conn(), q, func(stmt *sqlite3.Stmt) error {
			if rp := sqlite.ScanNullText(stmt, 0); rp != nil && *rp != "" {
				repoSet[*rp] = struct{}{}
			}
			if rev := stmt.ColumnText(1); rev != "" {
				revSet[rev] = struct{}{}
			}
			return nil
		}, stringsToAny(chunk)...); err != nil {
			return err
		}
	}
	return nil
}

func collectTableScopesInDB(
	r store.Reader,
	table string,
	idCol string,
	ids []string,
	repoSet map[string]struct{},
	wtSet map[string]struct{},
) error {
	for start := 0; start < len(ids); start += AdmissionChunkSize {
		chunk := ids[start:min(start+AdmissionChunkSize, len(ids))]
		q := `SELECT repository_id, worktree_id FROM ` + table +
			` WHERE ` + idCol + ` IN (` + sqlite.Placeholders(len(chunk)) + `) ` +
			`AND (repository_id IS NOT NULL OR worktree_id IS NOT NULL)`
		if err := sqlite.ForEach(r.Conn(), q, func(stmt *sqlite3.Stmt) error {
			if rp := sqlite.ScanNullText(stmt, 0); rp != nil && *rp != "" {
				repoSet[*rp] = struct{}{}
			}
			if wt := sqlite.ScanNullText(stmt, 1); wt != nil && *wt != "" {
				wtSet[*wt] = struct{}{}
			}
			return nil
		}, stringsToAny(chunk)...); err != nil {
			return err
		}
	}
	return nil
}

func anyRevisionDeletedInDB(r store.Reader, revSet map[string]struct{}) (bool, error) {
	if len(revSet) == 0 {
		return false, nil
	}
	deleted := false
	err := sqlite.ForEach(r.Conn(), `SELECT exact_revision_ids_json FROM object_deletions`,
		func(stmt *sqlite3.Stmt) error {
			if deleted {
				return nil
			}
			var revs []string
			if json.Unmarshal([]byte(stmt.ColumnText(0)), &revs) == nil {
				for _, rv := range revs {
					if _, ok := revSet[rv]; ok {
						deleted = true
						return nil
					}
				}
			}
			return nil
		},
	)
	return deleted, err
}
