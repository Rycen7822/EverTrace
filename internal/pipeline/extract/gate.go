package extract

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strings"

	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

// AccessCheckInput describes the repository, worktree, and ref set verified
// directly against SQLite (even when an external RefsAdmissionFunc is nil).
type AccessCheckInput struct {
	RepoIDs     []model.RepositoryID
	WorktreeIDs []model.WorktreeID
	DBRefs      []string
	AdmitRefs   []string
}

// IsRepositoryBlocked reports whether repoID is purged, user_disabled, or trust_revoked.
func IsRepositoryBlocked(r store.Reader, repoID model.RepositoryID) (bool, error) {
	if repoID == "" {
		return true, nil
	}
	return store.IsRepositoryBlocked(r, repoID.String())
}

// CollectDigestSourceRefs collects all source, observation, receipt, and object/revision
// references carried by an episode and semantic digest.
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

// CollectAtomRefs collects all observation, evidence, and revision refs on an active atom.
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

// CollectProcedureRefs collects all evidence, support revision, and scope refs on a procedure.
func CollectProcedureRefs(proc model.ProcedureRevision) []string {
	refs := make([]string, 0, len(proc.Draft.EvidenceRefs)+len(proc.Draft.SupportRevisionRefs)+4)
	refs = append(refs, proc.ProcedureID.String(), proc.RevisionID.String())
	if proc.Draft.Scope.WorktreeID != "" {
		refs = append(refs, proc.Draft.Scope.WorktreeID.String())
	}
	refs = appendProcedureDraftRefs(refs, &proc.Draft)
	return sortedUniqueStrings(refs)
}

// CollectProposalRefs collects all target, base revision, cohort, evidence, and payload refs on a proposal.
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

// CollectCandidateRefs returns all refs referenced by a reconcile CandidateEntry.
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

// DigestAccessInput builds an AccessCheckInput covering the episode and digest repositories,
// worktrees, and all referenced observations/receipts/objects.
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

// DigestBlockedInDB reports whether an episode+digest pair touches any blocked repository,
// suppressed observation, or deleted object.
func DigestBlockedInDB(r store.Reader, ep model.WorkEpisode, d model.SemanticDigest) (bool, error) {
	return AccessBlockedInDB(r, DigestAccessInput(ep, d))
}

// AccessBlockedInDB enforces direct SQLite repository access, observation suppression,
// secondary-repository blocking, and object_deletions checks inside an existing reader/tx.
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

// RefsBlockedInDB checks whether repoID (if non-nil) or any reference in refs is blocked
// by repositories.(user_disabled|trust_revoked), scope_purges, suppression_hashes, or object_deletions.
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

// CheckAccess verifies direct SQLite access/suppression/deletion gates in a short ReadTx
// (even when admit == nil) and then runs admit in chunks of AdmissionChunkSize.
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
		case strings.HasPrefix(ref, "obs:"):
			if _, err := model.ParseSourceObservationID(ref); err == nil {
				sourceRefs = append(sourceRefs, ref)
			}
		case strings.HasPrefix(ref, "src:"):
			if _, err := model.ParseSourceReceiptID(ref); err == nil {
				sourceRefs = append(sourceRefs, ref)
			}
		case strings.HasPrefix(ref, "atom:"):
			if _, err := model.ParseAtomID(ref); err == nil {
				atomIDs = append(atomIDs, ref)
			}
		case strings.HasPrefix(ref, "proc:"):
			if _, err := model.ParseProcedureID(ref); err == nil {
				procIDs = append(procIDs, ref)
			}
		case strings.HasPrefix(ref, "core:"):
			if _, err := model.ParseCoreMembershipID(ref); err == nil {
				coreIDs = append(coreIDs, ref)
			}
		case strings.HasPrefix(ref, "prop:"):
			if _, err := model.ParseRevisionProposalID(ref); err == nil {
				propIDs = append(propIDs, ref)
			}
		case strings.HasPrefix(ref, "dig:"):
			if _, err := model.ParseSemanticDigestID(ref); err == nil {
				digestIDs = append(digestIDs, ref)
			}
		case strings.HasPrefix(ref, "repo:"):
			if _, err := model.ParseRepositoryID(ref); err == nil {
				repoSet[ref] = struct{}{}
			}
		case strings.HasPrefix(ref, "wt:"):
			if _, err := model.ParseWorktreeID(ref); err == nil {
				wtSet[ref] = struct{}{}
			}
		case !strings.Contains(ref, ":"):
			if _, err := model.ParseRevisionID(ref); err == nil {
				revSet[ref] = struct{}{}
			}
		}
	}

	// 1-2. Inspect all obs:/src: refs via store.InspectSourceRefsScope (suppression_hashes,
	//      blocked sessions, and secondary repo/worktree/task scopes).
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

	// 3. Resolve referenced proposals -> target_id / base_revision_id / scope.
	if len(propIDs) > 0 {
		propIDs = sortedUniqueStrings(propIDs)
		if err := collectProposalTargetsInDB(
			r, propIDs, &atomIDs, &procIDs, &coreIDs, revSet, repoSet, wtSet,
		); err != nil {
			return false, err
		}
	}

	// 4. Check object_deletions and secondary scopes for referenced atoms, procedures, core memberships.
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
	}
	if len(digestIDs) > 0 {
		digestIDs = sortedUniqueStrings(digestIDs)
		if err := collectTableScopesInDB(
			r, "semantic_digests", "semantic_digest_id", digestIDs, repoSet, wtSet,
		); err != nil {
			return false, err
		}
	}

	// 5. Check exact_revision_ids in object_deletions and secondary scopes for referenced revisions.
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

	// 6. Resolve task closures and worktrees -> repository_id and check every secondary repository.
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
			`FROM proposals WHERE proposal_id IN (` + sqliteutil.Placeholders(len(chunk)) + `)`
		if err := sqliteutil.ForEach(r.Conn(), q, func(stmt *sqlite3.Stmt) error {
			kind := stmt.ColumnText(0)
			if tid := sqliteutil.ScanNullText(stmt, 1); tid != nil && *tid != "" {
				switch kind {
				case "atom":
					*atomIDs = append(*atomIDs, *tid)
				case "procedure":
					*procIDs = append(*procIDs, *tid)
				case "core_membership":
					*coreIDs = append(*coreIDs, *tid)
				}
			}
			if base := sqliteutil.ScanNullText(stmt, 2); base != nil && *base != "" {
				revSet[*base] = struct{}{}
			}
			if rp := sqliteutil.ScanNullText(stmt, 3); rp != nil && *rp != "" {
				repoSet[*rp] = struct{}{}
			}
			if wt := sqliteutil.ScanNullText(stmt, 4); wt != nil && *wt != "" {
				wtSet[*wt] = struct{}{}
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
			` WHERE ` + idCol + ` IN (` + sqliteutil.Placeholders(len(chunk)) + `) ` +
			`AND (repository_id IS NOT NULL OR worktree_id IS NOT NULL)`
		if err := sqliteutil.ForEach(r.Conn(), q, func(stmt *sqlite3.Stmt) error {
			if rp := sqliteutil.ScanNullText(stmt, 0); rp != nil && *rp != "" {
				repoSet[*rp] = struct{}{}
			}
			if wt := sqliteutil.ScanNullText(stmt, 1); wt != nil && *wt != "" {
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
	err := sqliteutil.ForEach(r.Conn(), `SELECT exact_revision_ids_json FROM object_deletions`,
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
