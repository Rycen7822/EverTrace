package search

import (
	"context"
	"slices"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

const closureBatchSize = 64

type ScopeClosure struct {
	DirectRepos           map[model.RepositoryID]struct{}
	AllRepos              map[model.RepositoryID]struct{}
	Worktrees             map[model.WorktreeID]struct{}
	InvalidRepo           bool
	HasUnresolvedWorktree bool
}

func (c *ScopeClosure) addDirectRepo(rid model.RepositoryID) {
	if c.DirectRepos == nil {
		c.DirectRepos = make(map[model.RepositoryID]struct{}, 1)
	}
	c.DirectRepos[rid] = struct{}{}
	c.addAllRepo(rid)
}

func (c *ScopeClosure) addAllRepo(rid model.RepositoryID) {
	if c.AllRepos == nil {
		c.AllRepos = make(map[model.RepositoryID]struct{}, 1)
	}
	c.AllRepos[rid] = struct{}{}
}

func (c *ScopeClosure) addWorktree(wid model.WorktreeID) {
	if c.Worktrees == nil {
		c.Worktrees = make(map[model.WorktreeID]struct{}, 1)
	}
	c.Worktrees[wid] = struct{}{}
}

func ClosureAllowed(
	closure ScopeClosure,
	repoCtx *model.RepositoryID,
	blockedRepos map[model.RepositoryID]struct{},
) bool {
	if closure.InvalidRepo {
		return false
	}
	if repoCtx != nil {
		if _, blk := blockedRepos[*repoCtx]; blk {
			return false
		}
	}
	for rid := range closure.AllRepos {
		if _, blk := blockedRepos[rid]; blk {
			return false
		}
	}
	if repoCtx != nil {
		if closure.HasUnresolvedWorktree && len(closure.DirectRepos) == 0 {
			return false
		}
		for rid := range closure.DirectRepos {
			if rid != *repoCtx {
				return false
			}
		}
		if len(closure.AllRepos) > 0 {
			if _, ok := closure.AllRepos[*repoCtx]; !ok {
				return false
			}
		}
	}
	return true
}

func checkClosureCtx(ctx context.Context, err error) error {
	if ctx != nil && ctx.Err() != nil {
		return ErrDeadlineExhausted
	}
	return err
}

func sortedRepoIDKeys(m map[model.RepositoryID]struct{}) []model.RepositoryID {
	if len(m) == 0 {
		return nil
	}
	out := make([]model.RepositoryID, 0, len(m))
	for rid := range m {
		out = append(out, rid)
	}
	slices.Sort(out)
	return out
}

type scopeHintSets struct {
	repos, wts, tasks map[string]struct{}
}

func newScopeHintSets() scopeHintSets {
	return scopeHintSets{
		repos: make(map[string]struct{}, 1),
		wts:   make(map[string]struct{}, 1),
		tasks: make(map[string]struct{}, 1),
	}
}

func (h *scopeHintSets) add(repo, wt, task string) {
	if repo != "" {
		h.repos[repo] = struct{}{}
	}
	if wt != "" {
		h.wts[wt] = struct{}{}
	}
	if task != "" {
		h.tasks[task] = struct{}{}
	}
}

func (h *scopeHintSets) addSlices(repos, wts, tasks []string) {
	for _, r := range repos {
		h.add(r, "", "")
	}
	for _, w := range wts {
		h.add("", w, "")
	}
	for _, t := range tasks {
		h.add("", "", t)
	}
}

func (h *scopeHintSets) addRefPrefix(objectKind, ref string) {
	if ref == "" {
		return
	}
	switch {
	case objectKind == "task" || strings.HasPrefix(ref, "task:"):
		h.tasks[ref] = struct{}{}
	case objectKind == "worktree" || strings.HasPrefix(ref, "wt:"):
		h.wts[ref] = struct{}{}
	case objectKind == "repository" || strings.HasPrefix(ref, "repo:"):
		h.repos[ref] = struct{}{}
	}
}

func resolveHintBatch(ctx context.Context, rx *store.ReadTx, hints []scopeHintSets) ([]ScopeClosure, error) {
	allWts := make(map[string]struct{})
	allTasks := make(map[string]struct{})
	for i := range hints {
		for w := range hints[i].wts {
			allWts[w] = struct{}{}
		}
		for t := range hints[i].tasks {
			allTasks[t] = struct{}{}
		}
	}

	var (
		reposByWt    map[string][]model.RepositoryID
		invalidWt    map[string]bool
		taskClosures map[string]ScopeClosure
		err          error
	)
	if rx != nil {
		if len(allWts) > 0 {
			if reposByWt, invalidWt, err = resolveWorktreeRepoIDs(ctx, rx, sortedSetKeys(allWts)); err != nil {
				return nil, err
			}
		}
		if len(allTasks) > 0 {
			if taskClosures, err = ResolveTaskScopeClosure(ctx, rx, sortedSetKeys(allTasks)); err != nil {
				return nil, err
			}
		}
	}

	closures := make([]ScopeClosure, len(hints))
	for i, h := range hints {
		var cl ScopeClosure
		for rStr := range h.repos {
			if rid, pErr := model.ParseRepositoryID(rStr); pErr != nil {
				cl.InvalidRepo = true
			} else {
				cl.addDirectRepo(rid)
			}
		}
		for wStr := range h.wts {
			if wid, pErr := model.ParseWorktreeID(wStr); pErr == nil {
				cl.addWorktree(wid)
			}
			if rx == nil {
				continue
			}
			if invalidWt[wStr] {
				cl.InvalidRepo = true
			}
			rids := reposByWt[wStr]
			if len(rids) == 0 && len(h.repos) == 0 {
				cl.HasUnresolvedWorktree = true
			}
			for _, rid := range rids {
				cl.addDirectRepo(rid)
			}
		}
		for tStr := range h.tasks {
			tc, ok := taskClosures[tStr]
			if !ok {
				continue
			}
			if tc.InvalidRepo {
				cl.InvalidRepo = true
			}
			if tc.HasUnresolvedWorktree && len(cl.DirectRepos) == 0 {
				cl.HasUnresolvedWorktree = true
			}
			for rid := range tc.AllRepos {
				cl.addAllRepo(rid)
			}
			for wid := range tc.Worktrees {
				cl.addWorktree(wid)
			}
		}
		closures[i] = cl
	}
	return closures, nil
}

func resolveWorktreeRepoIDs(
	ctx context.Context,
	rx *store.ReadTx,
	wtIDs []string,
) (map[string][]model.RepositoryID, map[string]bool, error) {
	reposByWt := make(map[string][]model.RepositoryID)
	invalidWt := make(map[string]bool)
	unique := codec.DedupSortedStrings(wtIDs)
	if rx == nil || len(unique) == 0 {
		return reposByWt, invalidWt, nil
	}
	rawByWt, err := store.ResolveWorktreeReposBatch(ctx, rx, unique)
	if err != nil {
		return nil, nil, checkClosureCtx(ctx, err)
	}
	for wtID, rawRepos := range rawByWt {
		for _, rStr := range rawRepos {
			if rid, pErr := model.ParseRepositoryID(rStr); pErr != nil {
				invalidWt[wtID] = true
			} else {
				reposByWt[wtID] = append(reposByWt[wtID], rid)
			}
		}
	}
	return reposByWt, invalidWt, nil
}

func ResolveTaskScopeClosure(
	ctx context.Context,
	rx *store.ReadTx,
	taskIDs []string,
) (map[string]ScopeClosure, error) {
	out := make(map[string]ScopeClosure)
	unique := codec.DedupSortedStrings(taskIDs)
	if len(unique) == 0 {
		return out, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ErrDeadlineExhausted
	}
	if rx == nil {
		return out, nil
	}
	rawClosures, err := store.ResolveTaskScopeClosures(ctx, rx, unique)
	if err != nil {
		return nil, checkClosureCtx(ctx, err)
	}
	for tid, raw := range rawClosures {
		var cl ScopeClosure
		for _, rStr := range raw.Repos {
			if rid, pErr := model.ParseRepositoryID(rStr); pErr != nil {
				cl.InvalidRepo = true
			} else {
				cl.addAllRepo(rid)
			}
		}
		for _, wStr := range raw.Worktrees {
			if wid, pErr := model.ParseWorktreeID(wStr); pErr == nil {
				cl.addWorktree(wid)
			}
		}
		if len(raw.StrictUnresolvedWorktrees) > 0 && len(raw.Repos) == 0 {
			cl.HasUnresolvedWorktree = true
		}
		out[tid] = cl
	}
	return out, nil
}

func ResolveScopeClosure(
	ctx context.Context,
	rx *store.ReadTx,
	repoStrs, wtStrs, taskStrs []string,
) (ScopeClosure, error) {
	if ctx != nil && ctx.Err() != nil {
		return ScopeClosure{}, ErrDeadlineExhausted
	}
	hints := newScopeHintSets()
	hints.addSlices(repoStrs, wtStrs, taskStrs)
	res, err := resolveHintBatch(ctx, rx, []scopeHintSets{hints})
	if err != nil {
		return ScopeClosure{}, err
	}
	return res[0], nil
}

func ResolveCandidateClosures(
	ctx context.Context,
	rx *store.ReadTx,
	candidates []SearchCandidate,
) ([]ScopeClosure, error) {
	if len(candidates) == 0 {
		return nil, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ErrDeadlineExhausted
	}

	hints := make([]scopeHintSets, len(candidates))
	for i, c := range candidates {
		h := newScopeHintSets()
		h.add(c.RepositoryID, c.WorktreeID, c.TaskID)
		h.addRefPrefix(c.ObjectKind, c.SourceRef)
		h.addRefPrefix(c.ObjectKind, c.CandidateID)
		hints[i] = h
	}

	if rx != nil {
		conn := rx.Conn()
		if err := enrichCandidatesFromSearchDocs(ctx, conn, candidates, hints); err != nil {
			return nil, err
		}
		for i, c := range candidates {
			if len(hints[i].repos) > 0 {
				continue
			}
			rHints, wHints, tHints, err := lookupObjectScopeHints(ctx, conn, c.ObjectKind, c.SourceRef, c.CandidateID)
			if err != nil {
				return nil, err
			}
			hints[i].addSlices(rHints, wHints, tHints)
		}
	}
	return resolveHintBatch(ctx, rx, hints)
}

func ResolveObjectClosure(
	ctx context.Context,
	rx *store.ReadTx,
	objectKind, objectID, revisionID string,
	docRepoID *string,
) (ScopeClosure, error) {
	if ctx != nil && ctx.Err() != nil {
		return ScopeClosure{}, ErrDeadlineExhausted
	}
	hints := newScopeHintSets()
	hints.add(derefStr(docRepoID), "", "")
	hints.addRefPrefix(objectKind, objectID)
	hints.addRefPrefix(objectKind, revisionID)

	if rx != nil {
		conn := rx.Conn()
		rHints, wHints, tHints, err := lookupObjectScopeHints(ctx, conn, objectKind, objectID, revisionID)
		if err != nil {
			return ScopeClosure{}, err
		}
		hints.addSlices(rHints, wHints, tHints)
		if len(hints.repos) == 0 && len(hints.wts) == 0 && len(hints.tasks) == 0 {
			sr, sw, st, sErr := lookupSearchDocScopeHints(ctx, conn, objectID, revisionID)
			if sErr != nil {
				return ScopeClosure{}, sErr
			}
			hints.addSlices(sr, sw, st)
		}
	}
	res, err := resolveHintBatch(ctx, rx, []scopeHintSets{hints})
	if err != nil {
		return ScopeClosure{}, err
	}
	return res[0], nil
}

func enrichCandidatesFromSearchDocs(
	ctx context.Context,
	conn *sqlite3.Conn,
	candidates []SearchCandidate,
	hints []scopeHintSets,
) error {
	keyToIdxs := make(map[string][]int)
	var keys []string
	addKey := func(k string, idx int) {
		if k == "" {
			return
		}
		if _, seen := keyToIdxs[k]; !seen {
			keys = append(keys, k)
		}
		keyToIdxs[k] = append(keyToIdxs[k], idx)
	}
	for i, c := range candidates {
		if c.RepositoryID != "" && (c.WorktreeID != "" || c.TaskID != "") {
			continue
		}
		addKey(c.DocID, i)
		if c.CandidateID != c.DocID {
			addKey(c.CandidateID, i)
		}
		if c.SourceRef != c.DocID && c.SourceRef != c.CandidateID {
			addKey(c.SourceRef, i)
		}
	}
	for start := 0; start < len(keys); start += closureBatchSize {
		if ctx != nil && ctx.Err() != nil {
			return ErrDeadlineExhausted
		}
		batch := keys[start:min(start+closureBatchSize, len(keys))]
		ph := sqlite.Placeholders(len(batch))
		q := `SELECT doc_id, candidate_id, source_ref, repository_id, worktree_id, task_id ` +
			`FROM search_docs WHERE doc_id IN (` + ph + `) OR candidate_id IN (` + ph + `) OR source_ref IN (` + ph + `)`
		args := make([]any, 0, len(batch)*3)
		for range 3 {
			for _, k := range batch {
				args = append(args, k)
			}
		}
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			rID := derefStr(sqlite.ScanNullText(stmt, 3))
			wID := derefStr(sqlite.ScanNullText(stmt, 4))
			tID := derefStr(sqlite.ScanNullText(stmt, 5))
			for col := range 3 {
				for _, idx := range keyToIdxs[derefStr(sqlite.ScanNullText(stmt, col))] {
					hints[idx].add(rID, wID, tID)
				}
			}
			return nil
		}, args...); err != nil {
			return checkClosureCtx(ctx, err)
		}
	}
	return nil
}

func queryScopeTriple(
	ctx context.Context,
	conn *sqlite3.Conn,
	sqlStr string,
	args ...any,
) (repos, wts, tasks []string, found bool, err error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, nil, nil, false, ErrDeadlineExhausted
	}
	err = sqlite.ForEach(conn, sqlStr, func(stmt *sqlite3.Stmt) error {
		found = true
		if r := derefStr(sqlite.ScanNullText(stmt, 0)); r != "" {
			repos = append(repos, r)
		}
		if w := derefStr(sqlite.ScanNullText(stmt, 1)); w != "" {
			wts = append(wts, w)
		}
		if t := derefStr(sqlite.ScanNullText(stmt, 2)); t != "" {
			tasks = append(tasks, t)
		}
		return nil
	}, args...)
	if err != nil {
		return nil, nil, nil, false, checkClosureCtx(ctx, err)
	}
	return repos, wts, tasks, found, nil
}

type scopeHintSpec struct {
	cols, table, revCol, objWhere string
}

var objectScopeSpecs = map[string]scopeHintSpec{
	"atom_revision":              {"repository_id, worktree_id, task_id", "atoms", "revision_id", "atom_id = ? AND is_current = 1"},
	"atom":                       {"repository_id, worktree_id, task_id", "atoms", "revision_id", "atom_id = ? AND is_current = 1"},
	"procedure_revision":         {"repository_id, worktree_id, NULL", "procedures", "revision_id", "procedure_id = ? AND is_current = 1"},
	"procedure":                  {"repository_id, worktree_id, NULL", "procedures", "revision_id", "procedure_id = ? AND is_current = 1"},
	"work_episode":               {"repository_id, worktree_id, task_id", "work_episodes", "revision_id", "episode_id = ? AND is_current = 1"},
	"workstream": {
		"repository_id, worktree_id, task_id", "work_episodes", "revision_id",
		"episode_id = ? AND is_current = 1 AND boundary_status = 'workstream'",
	},
	"revision_proposal_revision": {"repository_id, worktree_id, task_id", "proposals", "proposal_revision_id", "proposal_id = ? AND is_current = 1"},
	"proposal":                   {"repository_id, worktree_id, task_id", "proposals", "proposal_revision_id", "proposal_id = ? AND is_current = 1"},
	"core_membership": {
		"repository_id, NULL, NULL", "core_memberships", "membership_revision_id", "core_membership_id = ? AND is_current = 1",
	},
}

func lookupObjectScopeHints(
	ctx context.Context,
	conn *sqlite3.Conn,
	objectKind, objectID, revisionID string,
) (repos, wts, tasks []string, err error) {
	if conn == nil || (objectID == "" && revisionID == "") {
		return nil, nil, nil, nil
	}
	if sp, ok := objectScopeSpecs[objectKind]; ok {
		base := `SELECT ` + sp.cols + ` FROM ` + sp.table + ` WHERE `
		if revisionID != "" {
			r, w, t, found, qErr := queryScopeTriple(ctx, conn, base+sp.revCol+` = ?`, revisionID)
			if qErr != nil || found {
				return r, w, t, qErr
			}
		}
		if objectID != "" {
			r, w, t, _, qErr := queryScopeTriple(ctx, conn, base+sp.objWhere, objectID)
			return r, w, t, qErr
		}
		return nil, nil, nil, nil
	}

	switch objectKind {
	case "semantic_digest":
		ref := firstNonEmpty(objectID, revisionID)
		r, w, t, _, qErr := queryScopeTriple(ctx, conn,
			`SELECT repository_id, worktree_id, task_id FROM semantic_digests WHERE semantic_digest_id = ?`, ref)
		return r, w, t, qErr
	case SearchEvidenceSurface, "source_observation", "source_receipt":
		lookup := firstNonEmpty(objectID, revisionID)
		if cand, pErr := model.ParseEvidenceCandidateRef(lookup); pErr == nil {
			lookup = cand.ObservationID.String()
		}
		r, w, t, _, qErr := queryScopeTriple(ctx, conn,
			`SELECT repository_id, worktree_id, task_id FROM source_records WHERE source_observation_id = ? OR source_receipt_id = ?`,
			lookup, lookup)
		return r, w, t, qErr
	case "work_binding", "operation", "scope_effect":
		ref := firstNonEmpty(revisionID, objectID)
		q := `SELECT repository_id, worktree_id, primary_task_id FROM work_bindings ` +
			`WHERE record_id = ? OR revision_id = ? OR (object_id = ? AND is_current = 1)`
		r, w, t, _, qErr := queryScopeTriple(ctx, conn, q, ref, ref, objectID)
		return r, w, t, qErr
	case "task":
		if revisionID != "" && !strings.HasPrefix(revisionID, "task:") {
			_, _, t, _, qErr := queryScopeTriple(ctx, conn, `SELECT NULL, NULL, task_id FROM tasks WHERE revision_id = ?`, revisionID)
			return nil, nil, t, qErr
		}
	}
	return nil, nil, nil, nil
}

func lookupSearchDocScopeHints(
	ctx context.Context,
	conn *sqlite3.Conn,
	objectID, revisionID string,
) (repos, wts, tasks []string, err error) {
	if conn == nil || (objectID == "" && revisionID == "") {
		return nil, nil, nil, nil
	}
	if revisionID != "" {
		r, w, t, found, qErr := queryScopeTriple(ctx, conn,
			`SELECT repository_id, worktree_id, task_id FROM search_docs WHERE doc_id = ? OR candidate_id = ?`,
			revisionID, revisionID)
		if qErr != nil || found {
			return r, w, t, qErr
		}
	}
	if objectID != "" {
		r, w, t, _, qErr := queryScopeTriple(ctx, conn,
			`SELECT repository_id, worktree_id, task_id FROM search_docs WHERE doc_id = ? OR source_ref = ?`,
			objectID, objectID)
		return r, w, t, qErr
	}
	return nil, nil, nil, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
