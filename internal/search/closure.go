package search

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"evertrace/internal/model"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

const closureBatchSize = 64

// ScopeClosure holds the controlling repositories and worktrees resolved for a
// candidate, object, or task across worktrees, workstreams, work_episodes,
// work_attempts, work_bindings, and tasks.payload_json.scope_memberships.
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

// ClosureAllowed enforces fail-closed blocked-repository gates and cross-repo
// workspace containment for a resolved ScopeClosure.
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

func dedupNonEmpty(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func addToStrSet(dst map[string]struct{}, val string) {
	if val != "" {
		dst[val] = struct{}{}
	}
}

func addOptStrToSet(dst map[string]struct{}, val *string) {
	if val != nil && *val != "" {
		dst[*val] = struct{}{}
	}
}

func addRefPrefixScope(
	objectKind, ref string,
	repoSet, wtSet, taskSet map[string]struct{},
) {
	if ref == "" {
		return
	}
	switch {
	case objectKind == "task" || strings.HasPrefix(ref, "task:"):
		taskSet[ref] = struct{}{}
	case objectKind == "worktree" || strings.HasPrefix(ref, "wt:"):
		wtSet[ref] = struct{}{}
	case objectKind == "repository" || strings.HasPrefix(ref, "repo:"):
		repoSet[ref] = struct{}{}
	}
}

func resolveWorktreeRepoIDs(
	ctx context.Context,
	conn *sqlite3.Conn,
	wtIDs []string,
) (map[string][]model.RepositoryID, map[string]bool, error) {
	reposByWt := make(map[string][]model.RepositoryID)
	invalidWt := make(map[string]bool)
	unique := dedupNonEmpty(wtIDs)
	if conn == nil || len(unique) == 0 {
		return reposByWt, invalidWt, nil
	}
	for start := 0; start < len(unique); start += closureBatchSize {
		if ctx != nil && ctx.Err() != nil {
			return nil, nil, ErrDeadlineExhausted
		}
		end := min(start+closureBatchSize, len(unique))
		batch := unique[start:end]
		q := `SELECT DISTINCT worktree_id, repository_id FROM worktrees WHERE worktree_id IN (` +
			sqlPlaceholders(len(batch)) + `)`
		stmt, _, err := conn.Prepare(q)
		if err != nil {
			return nil, nil, checkClosureCtx(ctx, err)
		}
		for i, id := range batch {
			stmt.BindText(i+1, id)
		}
		for stmt.Step() {
			wtID := stmt.ColumnText(0)
			rStr := stmt.ColumnText(1)
			if rStr == "" {
				continue
			}
			rid, pErr := model.ParseRepositoryID(rStr)
			if pErr != nil {
				invalidWt[wtID] = true
				continue
			}
			reposByWt[wtID] = append(reposByWt[wtID], rid)
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return nil, nil, checkClosureCtx(ctx, stepErr)
		}
	}
	return reposByWt, invalidWt, nil
}

// ResolveTaskScopeClosure resolves controlling repositories and worktrees for
// every task ID in taskIDs across workstreams, work_episodes, work_attempts,
// work_bindings, tasks.payload_json.scope_memberships, and worktrees.
func ResolveTaskScopeClosure(
	ctx context.Context,
	rx *store.ReadTx,
	taskIDs []string,
) (map[string]ScopeClosure, error) {
	out := make(map[string]ScopeClosure)
	unique := dedupNonEmpty(taskIDs)
	if len(unique) == 0 {
		return out, nil
	}
	if ctx != nil && ctx.Err() != nil {
		return nil, ErrDeadlineExhausted
	}
	if rx == nil {
		return out, nil
	}
	conn := rx.Conn()
	taskWts := make(map[string]map[string]struct{}, len(unique))
	allWtSet := make(map[string]struct{})

	recordRepo := func(tid, rStr string) {
		if rStr == "" {
			return
		}
		cl := out[tid]
		rid, pErr := model.ParseRepositoryID(rStr)
		if pErr != nil {
			cl.InvalidRepo = true
		} else {
			cl.addAllRepo(rid)
		}
		out[tid] = cl
	}
	recordWt := func(tid, wStr string) {
		if wStr == "" {
			return
		}
		if taskWts[tid] == nil {
			taskWts[tid] = make(map[string]struct{})
		}
		taskWts[tid][wStr] = struct{}{}
		allWtSet[wStr] = struct{}{}
		if wid, pErr := model.ParseWorktreeID(wStr); pErr == nil {
			cl := out[tid]
			cl.addWorktree(wid)
			out[tid] = cl
		}
	}

	for start := 0; start < len(unique); start += closureBatchSize {
		if ctx != nil && ctx.Err() != nil {
			return nil, ErrDeadlineExhausted
		}
		end := min(start+closureBatchSize, len(unique))
		batch := unique[start:end]
		ph := sqlPlaceholders(len(batch))

		q := `SELECT task_id, repository_id, worktree_id FROM workstreams WHERE task_id IN (` + ph + `)
			UNION
			SELECT task_id, repository_id, worktree_id FROM work_episodes WHERE task_id IN (` + ph + `)
			UNION
			SELECT task_id, repository_id, worktree_id FROM work_attempts WHERE task_id IN (` + ph + `)
			UNION
			SELECT primary_task_id, repository_id, worktree_id FROM work_bindings WHERE primary_task_id IN (` + ph + `)`
		stmt, _, err := conn.Prepare(q)
		if err != nil {
			return nil, checkClosureCtx(ctx, err)
		}
		idx := 1
		for range 4 {
			for _, id := range batch {
				stmt.BindText(idx, id)
				idx++
			}
		}
		for stmt.Step() {
			tid := stmt.ColumnText(0)
			if rStr := scanOptText(stmt, 1); rStr != nil {
				recordRepo(tid, *rStr)
			}
			if wStr := scanOptText(stmt, 2); wStr != nil {
				recordWt(tid, *wStr)
			}
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return nil, checkClosureCtx(ctx, stepErr)
		}

		tStmt, _, err := conn.Prepare(
			`SELECT task_id, payload_json FROM tasks WHERE task_id IN (` + ph + `)`,
		)
		if err != nil {
			return nil, checkClosureCtx(ctx, err)
		}
		for i, id := range batch {
			tStmt.BindText(i+1, id)
		}
		for tStmt.Step() {
			tid := tStmt.ColumnText(0)
			raw := tStmt.ColumnText(1)
			var tp struct {
				ScopeMemberships []struct {
					RepositoryInstanceID *string  `json:"repository_instance_id"`
					WorktreeInstanceIDs  []string `json:"worktree_instance_ids"`
				} `json:"scope_memberships"`
			}
			if json.Unmarshal([]byte(raw), &tp) == nil {
				for _, sm := range tp.ScopeMemberships {
					if sm.RepositoryInstanceID != nil {
						recordRepo(tid, *sm.RepositoryInstanceID)
					}
					for _, wStr := range sm.WorktreeInstanceIDs {
						recordWt(tid, wStr)
					}
				}
			}
		}
		tErr := tStmt.Err()
		tStmt.Close()
		if tErr != nil {
			return nil, checkClosureCtx(ctx, tErr)
		}
	}

	if len(allWtSet) > 0 {
		allWtIDs := sortedSetKeys(allWtSet)
		reposByWt, invalidWt, err := resolveWorktreeRepoIDs(ctx, conn, allWtIDs)
		if err != nil {
			return nil, err
		}
		for tid, wts := range taskWts {
			cl := out[tid]
			for wStr := range wts {
				if invalidWt[wStr] {
					cl.InvalidRepo = true
				}
				for _, rid := range reposByWt[wStr] {
					cl.addAllRepo(rid)
				}
			}
			out[tid] = cl
		}
	}

	return out, nil
}

// ResolveScopeClosure resolves controlling repositories from direct repo IDs,
// worktree IDs (via worktrees), and task IDs (via the 6-table task closure).
func ResolveScopeClosure(
	ctx context.Context,
	rx *store.ReadTx,
	repoStrs, wtStrs, taskStrs []string,
) (ScopeClosure, error) {
	var cl ScopeClosure
	if ctx != nil && ctx.Err() != nil {
		return cl, ErrDeadlineExhausted
	}
	cleanRepos := dedupNonEmpty(repoStrs)
	cleanWts := dedupNonEmpty(wtStrs)
	cleanTasks := dedupNonEmpty(taskStrs)

	for _, rStr := range cleanRepos {
		rid, pErr := model.ParseRepositoryID(rStr)
		if pErr != nil {
			cl.InvalidRepo = true
			continue
		}
		cl.addDirectRepo(rid)
	}
	for _, wStr := range cleanWts {
		if wid, pErr := model.ParseWorktreeID(wStr); pErr == nil {
			cl.addWorktree(wid)
		}
	}
	if rx == nil {
		return cl, nil
	}

	if len(cleanWts) > 0 {
		reposByWt, invalidWt, err := resolveWorktreeRepoIDs(ctx, rx.Conn(), cleanWts)
		if err != nil {
			return ScopeClosure{}, err
		}
		for _, wStr := range cleanWts {
			if invalidWt[wStr] {
				cl.InvalidRepo = true
			}
			rids := reposByWt[wStr]
			if len(rids) == 0 && len(cleanRepos) == 0 {
				cl.HasUnresolvedWorktree = true
			}
			for _, rid := range rids {
				cl.addDirectRepo(rid)
			}
		}
	}
	if len(cleanTasks) > 0 {
		taskClosures, err := ResolveTaskScopeClosure(ctx, rx, cleanTasks)
		if err != nil {
			return ScopeClosure{}, err
		}
		for _, tStr := range cleanTasks {
			tc, ok := taskClosures[tStr]
			if !ok {
				continue
			}
			if tc.InvalidRepo {
				cl.InvalidRepo = true
			}
			for rid := range tc.AllRepos {
				cl.addAllRepo(rid)
			}
			for wid := range tc.Worktrees {
				cl.addWorktree(wid)
			}
		}
	}
	return cl, nil
}

// ResolveCandidateClosures batch-resolves controlling repositories for every
// candidate across candidate metadata, search_docs, authoritative object tables,
// worktrees, workstreams, work_episodes, work_attempts, work_bindings, and tasks.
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

	n := len(candidates)
	repoSets := make([]map[string]struct{}, n)
	wtSets := make([]map[string]struct{}, n)
	taskSets := make([]map[string]struct{}, n)

	for i, c := range candidates {
		repoSets[i] = make(map[string]struct{}, 1)
		wtSets[i] = make(map[string]struct{}, 1)
		taskSets[i] = make(map[string]struct{}, 1)
		addToStrSet(repoSets[i], c.RepositoryID)
		addToStrSet(wtSets[i], c.WorktreeID)
		addToStrSet(taskSets[i], c.TaskID)
		addRefPrefixScope(c.ObjectKind, c.SourceRef, repoSets[i], wtSets[i], taskSets[i])
		addRefPrefixScope(c.ObjectKind, c.CandidateID, repoSets[i], wtSets[i], taskSets[i])
	}

	if rx != nil {
		conn := rx.Conn()
		if err := enrichCandidatesFromSearchDocs(
			ctx, conn, candidates, repoSets, wtSets, taskSets,
		); err != nil {
			return nil, err
		}
		for i, c := range candidates {
			if len(repoSets[i]) > 0 {
				continue
			}
			rHints, wHints, tHints, err := lookupObjectScopeHints(
				ctx, conn, c.ObjectKind, c.SourceRef, c.CandidateID,
			)
			if err != nil {
				return nil, err
			}
			for _, r := range rHints {
				addToStrSet(repoSets[i], r)
			}
			for _, w := range wHints {
				addToStrSet(wtSets[i], w)
			}
			for _, t := range tHints {
				addToStrSet(taskSets[i], t)
			}
		}
	}

	allWtSet := make(map[string]struct{})
	allTaskSet := make(map[string]struct{})
	for i := range candidates {
		for w := range wtSets[i] {
			allWtSet[w] = struct{}{}
		}
		for t := range taskSets[i] {
			allTaskSet[t] = struct{}{}
		}
	}

	var (
		reposByWt    map[string][]model.RepositoryID
		invalidWt    map[string]bool
		taskClosures map[string]ScopeClosure
	)
	if rx != nil {
		var err error
		if len(allWtSet) > 0 {
			reposByWt, invalidWt, err = resolveWorktreeRepoIDs(
				ctx, rx.Conn(), sortedSetKeys(allWtSet),
			)
			if err != nil {
				return nil, err
			}
		}
		if len(allTaskSet) > 0 {
			taskClosures, err = ResolveTaskScopeClosure(ctx, rx, sortedSetKeys(allTaskSet))
			if err != nil {
				return nil, err
			}
		}
	}

	closures := make([]ScopeClosure, n)
	for i := range candidates {
		var cl ScopeClosure
		for rStr := range repoSets[i] {
			rid, pErr := model.ParseRepositoryID(rStr)
			if pErr != nil {
				cl.InvalidRepo = true
				continue
			}
			cl.addDirectRepo(rid)
		}
		for wStr := range wtSets[i] {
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
			if len(rids) == 0 && len(repoSets[i]) == 0 {
				cl.HasUnresolvedWorktree = true
			}
			for _, rid := range rids {
				cl.addDirectRepo(rid)
			}
		}
		for tStr := range taskSets[i] {
			tc, ok := taskClosures[tStr]
			if !ok {
				continue
			}
			if tc.InvalidRepo {
				cl.InvalidRepo = true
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

// ResolveObjectClosure resolves controlling repositories for an object targeted
// by AuthorizeObject across docRepoID, authoritative tables, search_docs, and
// the 6-table worktree/task closure.
func ResolveObjectClosure(
	ctx context.Context,
	rx *store.ReadTx,
	objectKind, objectID, revisionID string,
	docRepoID *string,
) (ScopeClosure, error) {
	if ctx != nil && ctx.Err() != nil {
		return ScopeClosure{}, ErrDeadlineExhausted
	}
	repoSet := make(map[string]struct{}, 2)
	wtSet := make(map[string]struct{}, 2)
	taskSet := make(map[string]struct{}, 2)

	addOptStrToSet(repoSet, docRepoID)
	addRefPrefixScope(objectKind, objectID, repoSet, wtSet, taskSet)
	addRefPrefixScope(objectKind, revisionID, repoSet, wtSet, taskSet)

	if rx != nil {
		conn := rx.Conn()
		rHints, wHints, tHints, err := lookupObjectScopeHints(
			ctx, conn, objectKind, objectID, revisionID,
		)
		if err != nil {
			return ScopeClosure{}, err
		}
		for _, r := range rHints {
			addToStrSet(repoSet, r)
		}
		for _, w := range wHints {
			addToStrSet(wtSet, w)
		}
		for _, t := range tHints {
			addToStrSet(taskSet, t)
		}
		if len(repoSet) == 0 && len(wtSet) == 0 && len(taskSet) == 0 {
			sr, sw, st, sErr := lookupSearchDocScopeHints(ctx, conn, objectID, revisionID)
			if sErr != nil {
				return ScopeClosure{}, sErr
			}
			for _, r := range sr {
				addToStrSet(repoSet, r)
			}
			for _, w := range sw {
				addToStrSet(wtSet, w)
			}
			for _, t := range st {
				addToStrSet(taskSet, t)
			}
		}
	}

	return ResolveScopeClosure(
		ctx, rx,
		sortedSetKeys(repoSet),
		sortedSetKeys(wtSet),
		sortedSetKeys(taskSet),
	)
}

type docScopeRow struct {
	repoID *string
	wtID   *string
	taskID *string
}

func enrichCandidatesFromSearchDocs(
	ctx context.Context,
	conn *sqlite3.Conn,
	candidates []SearchCandidate,
	repoSets, wtSets, taskSets []map[string]struct{},
) error {
	needIdx := make([]int, 0, len(candidates))
	for i, c := range candidates {
		if c.RepositoryID == "" || (c.WorktreeID == "" && c.TaskID == "") {
			needIdx = append(needIdx, i)
		}
	}
	if len(needIdx) == 0 {
		return nil
	}

	queryByCol := func(col string, idxs []int, keyFn func(SearchCandidate) string) ([]int, error) {
		keyToIdxs := make(map[string][]int, len(idxs))
		keys := make([]string, 0, len(idxs))
		for _, i := range idxs {
			k := keyFn(candidates[i])
			if k == "" {
				continue
			}
			if _, seen := keyToIdxs[k]; !seen {
				keys = append(keys, k)
			}
			keyToIdxs[k] = append(keyToIdxs[k], i)
		}
		if len(keys) == 0 {
			return idxs, nil
		}
		matched := make(map[int]struct{}, len(idxs))
		for start := 0; start < len(keys); start += closureBatchSize {
			if ctx != nil && ctx.Err() != nil {
				return nil, ErrDeadlineExhausted
			}
			end := min(start+closureBatchSize, len(keys))
			batch := keys[start:end]
			q := `SELECT ` + col + `, repository_id, worktree_id, task_id FROM search_docs WHERE ` +
				col + ` IN (` + sqlPlaceholders(len(batch)) + `)`
			stmt, _, err := conn.Prepare(q)
			if err != nil {
				return nil, checkClosureCtx(ctx, err)
			}
			for j, k := range batch {
				stmt.BindText(j+1, k)
			}
			for stmt.Step() {
				k := stmt.ColumnText(0)
				r := docScopeRow{
					repoID: scanOptText(stmt, 1),
					wtID:   scanOptText(stmt, 2),
					taskID: scanOptText(stmt, 3),
				}
				for _, i := range keyToIdxs[k] {
					matched[i] = struct{}{}
					addOptStrToSet(repoSets[i], r.repoID)
					addOptStrToSet(wtSets[i], r.wtID)
					addOptStrToSet(taskSets[i], r.taskID)
				}
			}
			stepErr := stmt.Err()
			stmt.Close()
			if stepErr != nil {
				return nil, checkClosureCtx(ctx, stepErr)
			}
		}
		rem := make([]int, 0, len(idxs))
		for _, i := range idxs {
			if _, ok := matched[i]; !ok {
				rem = append(rem, i)
			}
		}
		return rem, nil
	}

	rem, err := queryByCol("doc_id", needIdx, func(c SearchCandidate) string { return c.DocID })
	if err != nil || len(rem) == 0 {
		return err
	}
	rem, err = queryByCol("candidate_id", rem, func(c SearchCandidate) string { return c.CandidateID })
	if err != nil || len(rem) == 0 {
		return err
	}
	_, err = queryByCol("source_ref", rem, func(c SearchCandidate) string { return c.SourceRef })
	return err
}

func queryScopeTriple(
	ctx context.Context,
	conn *sqlite3.Conn,
	sqlStr string,
	args ...string,
) (repos, wts, tasks []string, found bool, err error) {
	if ctx != nil && ctx.Err() != nil {
		return nil, nil, nil, false, ErrDeadlineExhausted
	}
	stmt, _, err := conn.Prepare(sqlStr)
	if err != nil {
		return nil, nil, nil, false, checkClosureCtx(ctx, err)
	}
	defer stmt.Close()
	for i, a := range args {
		stmt.BindText(i+1, a)
	}
	for stmt.Step() {
		found = true
		if r := scanOptText(stmt, 0); r != nil && *r != "" {
			repos = append(repos, *r)
		}
		if w := scanOptText(stmt, 1); w != nil && *w != "" {
			wts = append(wts, *w)
		}
		if t := scanOptText(stmt, 2); t != nil && *t != "" {
			tasks = append(tasks, *t)
		}
	}
	if sErr := stmt.Err(); sErr != nil {
		return nil, nil, nil, false, checkClosureCtx(ctx, sErr)
	}
	return repos, wts, tasks, found, nil
}

func lookupObjectScopeHints(
	ctx context.Context,
	conn *sqlite3.Conn,
	objectKind, objectID, revisionID string,
) (repos, wts, tasks []string, err error) {
	if conn == nil || (objectID == "" && revisionID == "") {
		return nil, nil, nil, nil
	}
	lookupRevOrObj := func(revSQL, objSQL string) (bool, error) {
		if revisionID != "" {
			r, w, t, ok, qErr := queryScopeTriple(ctx, conn, revSQL, revisionID)
			if qErr != nil || ok {
				repos, wts, tasks = r, w, t
				return ok, qErr
			}
		}
		if objectID != "" {
			r, w, t, ok, qErr := queryScopeTriple(ctx, conn, objSQL, objectID)
			if qErr != nil || ok {
				repos, wts, tasks = r, w, t
				return ok, qErr
			}
		}
		return false, nil
	}

	switch objectKind {
	case "atom_revision", "atom":
		_, err = lookupRevOrObj(
			`SELECT repository_id, worktree_id, task_id FROM atoms WHERE revision_id = ?`,
			`SELECT repository_id, worktree_id, task_id FROM atoms WHERE atom_id = ? AND is_current = 1`,
		)
		return repos, wts, tasks, err

	case "procedure_revision", "procedure":
		_, err = lookupRevOrObj(
			`SELECT repository_id, worktree_id, NULL FROM procedures WHERE revision_id = ?`,
			`SELECT repository_id, worktree_id, NULL FROM procedures WHERE procedure_id = ? AND is_current = 1`,
		)
		return repos, wts, tasks, err

	case "semantic_digest":
		ref := objectID
		if ref == "" {
			ref = revisionID
		}
		r, w, t, _, qErr := queryScopeTriple(
			ctx, conn,
			`SELECT repository_id, worktree_id, task_id FROM semantic_digests WHERE semantic_digest_id = ?`,
			ref,
		)
		return r, w, t, qErr

	case SearchEvidenceSurface, "source_observation", "source_receipt":
		lookup := objectID
		if lookup == "" {
			lookup = revisionID
		}
		if cand, pErr := model.ParseEvidenceCandidateRef(lookup); pErr == nil {
			lookup = cand.ObservationID.String()
		}
		r, w, t, _, qErr := queryScopeTriple(
			ctx, conn,
			`SELECT repository_id, worktree_id, task_id FROM source_records `+
				`WHERE source_observation_id = ? OR source_receipt_id = ?`,
			lookup, lookup,
		)
		return r, w, t, qErr

	case "work_episode":
		_, err = lookupRevOrObj(
			`SELECT repository_id, worktree_id, task_id FROM work_episodes WHERE revision_id = ?`,
			`SELECT repository_id, worktree_id, task_id FROM work_episodes WHERE episode_id = ? AND is_current = 1`,
		)
		return repos, wts, tasks, err

	case "workstream":
		_, err = lookupRevOrObj(
			`SELECT repository_id, worktree_id, task_id FROM workstreams WHERE revision_id = ?`,
			`SELECT repository_id, worktree_id, task_id FROM workstreams WHERE workstream_id = ? AND is_current = 1`,
		)
		return repos, wts, tasks, err

	case "work_attempt":
		_, err = lookupRevOrObj(
			`SELECT repository_id, worktree_id, task_id FROM work_attempts WHERE revision_id = ?`,
			`SELECT repository_id, worktree_id, task_id FROM work_attempts WHERE attempt_id = ? AND is_current = 1`,
		)
		return repos, wts, tasks, err

	case "work_binding", "operation", "scope_effect":
		ref := revisionID
		if ref == "" {
			ref = objectID
		}
		r, w, t, _, qErr := queryScopeTriple(
			ctx, conn,
			`SELECT repository_id, worktree_id, primary_task_id FROM work_bindings `+
				`WHERE record_id = ? OR revision_id = ? OR (object_id = ? AND is_current = 1)`,
			ref, ref, objectID,
		)
		return r, w, t, qErr

	case "revision_proposal_revision", "proposal":
		_, err = lookupRevOrObj(
			`SELECT repository_id, worktree_id, task_id FROM proposals WHERE proposal_revision_id = ?`,
			`SELECT repository_id, worktree_id, task_id FROM proposals WHERE proposal_id = ? AND is_current = 1`,
		)
		return repos, wts, tasks, err

	case "core_membership":
		_, err = lookupRevOrObj(
			`SELECT repository_id, NULL, NULL FROM core_memberships WHERE membership_revision_id = ?`,
			`SELECT repository_id, NULL, NULL FROM core_memberships WHERE core_membership_id = ? AND is_current = 1`,
		)
		return repos, wts, tasks, err

	case "procedure_usage_revision", "procedure_usage":
		_, err = lookupRevOrObj(
			`SELECT repository_id, worktree_id, task_id FROM procedure_usages WHERE usage_revision_id = ?`,
			`SELECT repository_id, worktree_id, task_id FROM procedure_usages WHERE procedure_usage_id = ? AND is_current = 1`,
		)
		return repos, wts, tasks, err

	case "procedure_negative_evidence":
		ref := objectID
		if ref == "" {
			ref = revisionID
		}
		r, w, t, _, qErr := queryScopeTriple(
			ctx, conn,
			`SELECT repository_id, worktree_id, task_id FROM procedure_negative_evidence WHERE negative_evidence_id = ?`,
			ref,
		)
		return r, w, t, qErr

	case "task":
		if revisionID != "" && !strings.HasPrefix(revisionID, "task:") {
			_, _, t, _, qErr := queryScopeTriple(
				ctx, conn,
				`SELECT NULL, NULL, task_id FROM tasks WHERE revision_id = ?`,
				revisionID,
			)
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
		r, w, t, ok, qErr := queryScopeTriple(
			ctx, conn,
			`SELECT repository_id, worktree_id, task_id FROM search_docs WHERE doc_id = ? OR candidate_id = ?`,
			revisionID, revisionID,
		)
		if qErr != nil || ok {
			return r, w, t, qErr
		}
	}
	if objectID != "" {
		r, w, t, _, qErr := queryScopeTriple(
			ctx, conn,
			`SELECT repository_id, worktree_id, task_id FROM search_docs WHERE doc_id = ? OR source_ref = ?`,
			objectID, objectID,
		)
		return r, w, t, qErr
	}
	return nil, nil, nil, nil
}
