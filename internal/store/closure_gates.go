package store

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
	"github.com/ncruces/go-sqlite3"
)

const scopeBatchSize = 64

// TaskScopeClosure captures the controlling repositories and linked worktrees
// discovered for a task across all 6 closure sources (workstreams, work_episodes,
// work_attempts, work_bindings, tasks.payload_json, and worktrees).
//
// UnresolvedWorktrees lists worktrees not present in the worktrees table.
// StrictUnresolvedWorktrees is the subset of UnresolvedWorktrees that appeared
// on a row or membership without a direct sibling repository ID.
type TaskScopeClosure struct {
	Repos                     []string
	Worktrees                 []string
	UnresolvedWorktrees       []string
	StrictUnresolvedWorktrees []string
}

// RepositoryGateState describes the durable gate state for one repository ID.
type RepositoryGateState struct {
	Repository *Repository
	Purged     bool
}

// SourceRefsScopeOpts configures InspectSourceRefsScope.
type SourceRefsScopeOpts struct {
	// FailOnMissingObs sets Blocked=true when any normalized obs:/src: ref has no
	// matching row in source_records.
	FailOnMissingObs bool
	// SkipSessionCheck skips querying sessions for discovered/extra instance &
	// session IDs. By default (false), sessions are inspected fail-closed.
	SkipSessionCheck bool
	// ExtraSourceInstanceIDs and ExtraSessionIDs are inspected alongside refs
	// discovered from source_records when session checking is enabled.
	ExtraSourceInstanceIDs []string
	ExtraSessionIDs        []string
}

// SourceRefsScope summarizes controlling scopes, suppression hits, and session
// block checks for a batch of obs:/src:/ev: references.
type SourceRefsScope struct {
	ObservationIDs    []string
	SuppressionHashes []string
	Repos             []string
	Worktrees         []string
	Tasks             []string
	SourceInstanceIDs []string
	SessionIDs        []string
	MissingRefs       []string
	Suppressed        bool
	SessionBlocked    bool
	Blocked           bool
}

func dedupSortedNonEmpty(in []string) []string {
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
	sort.Strings(out)
	return out
}

func sortedMapKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func stringsToAnyArgs(ss []string) []any {
	args := make([]any, len(ss))
	for i, s := range ss {
		args[i] = s
	}
	return args
}

func bindReaderCtx(ctx context.Context, r Reader) (func(), error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if r == nil || r.Conn() == nil {
		return func() {}, nil
	}
	if ctx != nil && ctx != r.Context() && ctx.Done() != nil {
		old := r.Conn().SetInterrupt(ctx)
		return func() { r.Conn().SetInterrupt(old) }, nil
	}
	return func() {}, nil
}

// ResolveWorktreeReposBatch resolves worktree_id -> sorted distinct repository_ids
// from the worktrees table in 64-item chunks.
func ResolveWorktreeReposBatch(
	ctx context.Context,
	r Reader,
	worktreeIDs []string,
) (map[string][]string, error) {
	out := make(map[string][]string)
	unique := dedupSortedNonEmpty(worktreeIDs)
	if len(unique) == 0 {
		return out, nil
	}
	restore, err := bindReaderCtx(ctx, r)
	if err != nil {
		return nil, err
	}
	defer restore()
	if r == nil || r.Conn() == nil {
		return out, nil
	}
	conn := r.Conn()

	sets := make(map[string]map[string]struct{}, len(unique))
	for start := 0; start < len(unique); start += scopeBatchSize {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		q := `SELECT DISTINCT worktree_id, repository_id FROM worktrees` +
			` WHERE worktree_id IN (` + placeholders(len(chunk)) + `)` +
			` AND repository_id IS NOT NULL AND repository_id <> ''`
		if err := sqliteutil.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			wtID := stmt.ColumnText(0)
			repoID := stmt.ColumnText(1)
			if wtID == "" || repoID == "" {
				return nil
			}
			if sets[wtID] == nil {
				sets[wtID] = make(map[string]struct{}, 1)
			}
			sets[wtID][repoID] = struct{}{}
			return nil
		}, stringsToAnyArgs(chunk)...); err != nil {
			return nil, err
		}
	}
	for wtID, rset := range sets {
		out[wtID] = sortedMapKeys(rset)
	}
	return out, nil
}

// ResolveWorktreeReposBatch resolves worktree_id -> repository_ids within r's transaction.
func (r *ReadTx) ResolveWorktreeReposBatch(
	ctx context.Context,
	worktreeIDs []string,
) (map[string][]string, error) {
	if ctx == nil {
		ctx = r.ctx
	}
	return ResolveWorktreeReposBatch(ctx, r, worktreeIDs)
}

// ResolveTaskScopeClosures resolves controlling repositories, linked worktrees,
// and unresolved worktrees for taskIDs in 64-item chunks across all 6 closure
// sources: workstreams, work_episodes, work_attempts, work_bindings,
// tasks.payload_json (all 6 scope_memberships aliases + optional top-level
// scope fields), and worktrees.
func ResolveTaskScopeClosures(
	ctx context.Context,
	r Reader,
	taskIDs []string,
) (map[string]TaskScopeClosure, error) {
	out := make(map[string]TaskScopeClosure)
	unique := dedupSortedNonEmpty(taskIDs)
	if len(unique) == 0 {
		return out, nil
	}
	restore, err := bindReaderCtx(ctx, r)
	if err != nil {
		return nil, err
	}
	defer restore()
	if r == nil || r.Conn() == nil {
		return out, nil
	}
	conn := r.Conn()

	type taskAcc struct {
		repos          map[string]struct{}
		wts            map[string]struct{}
		wtNoDirectRepo map[string]struct{}
	}
	accs := make(map[string]*taskAcc, len(unique))
	getAcc := func(tid string) *taskAcc {
		acc := accs[tid]
		if acc == nil {
			acc = &taskAcc{
				repos:          make(map[string]struct{}),
				wts:            make(map[string]struct{}),
				wtNoDirectRepo: make(map[string]struct{}),
			}
			accs[tid] = acc
		}
		return acc
	}
	allWts := make(map[string]struct{})
	addRepo := func(tid, rid string) bool {
		if rid == "" {
			return false
		}
		getAcc(tid).repos[rid] = struct{}{}
		return true
	}
	addWt := func(tid, wid string, hasDirectRepo bool) {
		if wid == "" {
			return
		}
		acc := getAcc(tid)
		acc.wts[wid] = struct{}{}
		if !hasDirectRepo {
			acc.wtNoDirectRepo[wid] = struct{}{}
		}
		allWts[wid] = struct{}{}
	}

	for start := 0; start < len(unique); start += scopeBatchSize {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		ph := placeholders(len(chunk))

		// Sources 1-4: workstreams, work_episodes, work_attempts, work_bindings.
		workQ := `SELECT task_id, repository_id, worktree_id FROM workstreams WHERE task_id IN (` + ph + `)
			UNION
			SELECT task_id, repository_id, worktree_id FROM work_episodes WHERE task_id IN (` + ph + `)
			UNION
			SELECT task_id, repository_id, worktree_id FROM work_attempts WHERE task_id IN (` + ph + `)
			UNION
			SELECT primary_task_id, repository_id, worktree_id FROM work_bindings WHERE primary_task_id IN (` + ph + `)`
		workArgs := make([]any, 0, len(chunk)*4)
		for range 4 {
			for _, tid := range chunk {
				workArgs = append(workArgs, tid)
			}
		}
		if err := sqliteutil.ForEach(conn, workQ, func(stmt *sqlite3.Stmt) error {
			tid := stmt.ColumnText(0)
			hasRepo := false
			if rid := scanNullText(stmt, 1); rid != nil && *rid != "" {
				hasRepo = addRepo(tid, *rid)
			}
			if wid := scanNullText(stmt, 2); wid != nil && *wid != "" {
				addWt(tid, *wid, hasRepo)
			}
			return nil
		}, workArgs...); err != nil {
			return nil, err
		}

		// Source 5: tasks.payload_json (scope_memberships + optional top-level scope fields).
		taskQ := `SELECT task_id, payload_json FROM tasks WHERE task_id IN (` + ph + `)`
		if err := sqliteutil.ForEach(conn, taskQ, func(stmt *sqlite3.Stmt) error {
			tid := stmt.ColumnText(0)
			var tp taskScopePayload
			if json.Unmarshal([]byte(stmt.ColumnText(1)), &tp) != nil {
				return nil
			}
			topHasRepo := false
			for _, rid := range tp.topLevelRepoIDs() {
				if addRepo(tid, rid) {
					topHasRepo = true
				}
			}
			for _, wid := range tp.topLevelWorktreeIDs() {
				addWt(tid, wid, topHasRepo)
			}
			for _, sm := range tp.ScopeMemberships {
				smHasRepo := false
				for _, rid := range sm.repoIDs() {
					if addRepo(tid, rid) {
						smHasRepo = true
					}
				}
				for _, wid := range sm.worktreeIDs() {
					addWt(tid, wid, smHasRepo)
				}
			}
			return nil
		}, stringsToAnyArgs(chunk)...); err != nil {
			return nil, err
		}
	}

	// Source 6: worktree_id -> worktrees.repository_id.
	var reposByWt map[string][]string
	if len(allWts) > 0 {
		reposByWt, err = ResolveWorktreeReposBatch(ctx, r, sortedMapKeys(allWts))
		if err != nil {
			return nil, err
		}
	}

	for tid, acc := range accs {
		wts := sortedMapKeys(acc.wts)
		var unresolved, strictUnresolved []string
		for _, wid := range wts {
			wtRepos := reposByWt[wid]
			if len(wtRepos) == 0 {
				unresolved = append(unresolved, wid)
				if _, strict := acc.wtNoDirectRepo[wid]; strict {
					strictUnresolved = append(strictUnresolved, wid)
				}
				continue
			}
			for _, rid := range wtRepos {
				acc.repos[rid] = struct{}{}
			}
		}
		out[tid] = TaskScopeClosure{
			Repos:                     sortedMapKeys(acc.repos),
			Worktrees:                 wts,
			UnresolvedWorktrees:       unresolved,
			StrictUnresolvedWorktrees: strictUnresolved,
		}
	}
	return out, nil
}

// ResolveTaskScopeClosures resolves task scope closures within r's transaction.
func (r *ReadTx) ResolveTaskScopeClosures(
	ctx context.Context,
	taskIDs []string,
) (map[string]TaskScopeClosure, error) {
	if ctx == nil {
		ctx = r.ctx
	}
	return ResolveTaskScopeClosures(ctx, r, taskIDs)
}

// IsRepositoryBlocked reports whether repoID is present in scope_purges or has
// user_disabled=1 or trust_revoked=1 in repositories. Empty repoID returns (false, nil).
func IsRepositoryBlocked(r Reader, repoID string) (bool, error) {
	if r == nil || r.Conn() == nil || repoID == "" {
		return false, nil
	}
	n, err := querySingleInt64(r.Conn(), `
		SELECT EXISTS (SELECT 1 FROM scope_purges WHERE repository_id = ?)
		    OR EXISTS (
		         SELECT 1 FROM repositories
		         WHERE repository_id = ? AND (user_disabled = 1 OR trust_revoked = 1)
		       )
	`, repoID, repoID)
	if err != nil {
		return false, err
	}
	return n != 0, nil
}

// BlockedRepositories returns the subset of repoIDs that are scope-purged,
// user_disabled, or trust_revoked, querying in 64-item chunks.
func BlockedRepositories(r Reader, repoIDs []string) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	unique := dedupSortedNonEmpty(repoIDs)
	if r == nil || r.Conn() == nil || len(unique) == 0 {
		return out, nil
	}
	conn := r.Conn()
	for start := 0; start < len(unique); start += scopeBatchSize {
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		ph := placeholders(len(chunk))
		q := `SELECT repository_id FROM scope_purges WHERE repository_id IN (` + ph + `)
			UNION
			SELECT repository_id FROM repositories WHERE repository_id IN (` + ph + `)
			  AND (user_disabled = 1 OR trust_revoked = 1)`
		args := make([]any, 0, len(chunk)*2)
		for range 2 {
			for _, rid := range chunk {
				args = append(args, rid)
			}
		}
		if err := sqliteutil.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			if rid := stmt.ColumnText(0); rid != "" {
				out[rid] = struct{}{}
			}
			return nil
		}, args...); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// BlockedRepositories returns blocked repository IDs within r's transaction.
func (r *ReadTx) BlockedRepositories(repoIDs []string) (map[string]struct{}, error) {
	return BlockedRepositories(r, repoIDs)
}

// AnyRepositoryBlocked reports whether any non-empty repository ID in repoIDs
// is scope-purged, user_disabled, or trust_revoked.
func AnyRepositoryBlocked(r Reader, repoIDs []string) (bool, error) {
	unique := dedupSortedNonEmpty(repoIDs)
	if r == nil || r.Conn() == nil || len(unique) == 0 {
		return false, nil
	}
	conn := r.Conn()
	for start := 0; start < len(unique); start += scopeBatchSize {
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		ph := placeholders(len(chunk))
		q := `SELECT EXISTS (SELECT 1 FROM scope_purges WHERE repository_id IN (` + ph + `))
			OR EXISTS (
			  SELECT 1 FROM repositories
			  WHERE repository_id IN (` + ph + `) AND (user_disabled = 1 OR trust_revoked = 1)
			)`
		args := make([]any, 0, len(chunk)*2)
		for range 2 {
			for _, rid := range chunk {
				args = append(args, rid)
			}
		}
		n, err := querySingleInt64(conn, q, args...)
		if err != nil {
			return false, err
		}
		if n != 0 {
			return true, nil
		}
	}
	return false, nil
}

// GetRepositoryGateStates loads durable repositories rows and scope_purges
// presence for repoIDs in 64-item chunks. Missing unpurged IDs are omitted.
func GetRepositoryGateStates(r Reader, repoIDs []string) (map[string]RepositoryGateState, error) {
	out := make(map[string]RepositoryGateState)
	unique := dedupSortedNonEmpty(repoIDs)
	if r == nil || r.Conn() == nil || len(unique) == 0 {
		return out, nil
	}
	conn := r.Conn()
	for start := 0; start < len(unique); start += scopeBatchSize {
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		ph := placeholders(len(chunk))
		args := stringsToAnyArgs(chunk)

		qRepo := `
			SELECT repository_id, repository_revision, predecessor_revision, derived_from,
			       object_format, common_dir_dev, common_dir_ino, current_path,
			       user_disabled, trust_revoked, revalidated_inventory_id,
			       recorded_at_us, updated_seq, payload_json
			FROM repositories
			WHERE repository_id IN (` + ph + `)`
		if err := sqliteutil.ForEach(conn, qRepo, func(stmt *sqlite3.Stmt) error {
			repo := scanRepository(stmt)
			st := out[repo.RepositoryID]
			st.Repository = &repo
			out[repo.RepositoryID] = st
			return nil
		}, args...); err != nil {
			return nil, err
		}

		qPurge := `SELECT repository_id FROM scope_purges WHERE repository_id IN (` + ph + `)`
		if err := sqliteutil.ForEach(conn, qPurge, func(stmt *sqlite3.Stmt) error {
			rid := stmt.ColumnText(0)
			st := out[rid]
			st.Purged = true
			out[rid] = st
			return nil
		}, args...); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// GetRepositoryGateStates loads durable repository gate states within r's transaction.
func (r *ReadTx) GetRepositoryGateStates(repoIDs []string) (map[string]RepositoryGateState, error) {
	return GetRepositoryGateStates(r, repoIDs)
}

// IsSessionBlocked reports whether a session's body_state or access_decision
// blocks reading or deriving from its observations.
func IsSessionBlocked(bodyState, accessDecision string) bool {
	if accessDecision == "revoked" {
		return true
	}
	switch bodyState {
	case "blocked_untrusted", "blocked_unapproved", "blocked_scope_unresolved":
		return true
	default:
		return false
	}
}

// IsObjectDeleted reports whether (kind, id) has a tombstone row in object_deletions.
func IsObjectDeleted(r Reader, kind, id string) (bool, error) {
	if r == nil || r.Conn() == nil || kind == "" || id == "" {
		return false, nil
	}
	n, err := querySingleInt64(
		r.Conn(),
		`SELECT EXISTS (SELECT 1 FROM object_deletions WHERE target_kind = ? AND target_id = ?)`,
		kind, id,
	)
	if err != nil {
		return false, err
	}
	return n != 0, nil
}

// IsObjectDeleted reports whether (kind, id) is tombstoned within r's transaction.
func (r *ReadTx) IsObjectDeleted(kind, id string) (bool, error) {
	return IsObjectDeleted(r, kind, id)
}

// InspectSourceRefsScope resolves chunked source_records metadata (observation IDs,
// suppression hashes, repos, worktrees, tasks, source instances, sessions), checks
// suppression_hashes, and unless opts.SkipSessionCheck is set checks linked sessions
// for blocked/revoked status and controlling scopes.
func InspectSourceRefsScope(
	r Reader,
	refs []string,
	opts SourceRefsScopeOpts,
) (*SourceRefsScope, error) {
	res := &SourceRefsScope{}
	if r == nil || r.Conn() == nil {
		return res, nil
	}
	conn := r.Conn()

	lookupSet := make(map[string]struct{}, len(refs))
	for _, ref := range refs {
		if ref == "" {
			continue
		}
		if ev, err := model.ParseEvidenceCandidateRef(ref); err == nil {
			lookupSet[ev.ObservationID.String()] = struct{}{}
			continue
		}
		if strings.HasPrefix(ref, "obs:") || strings.HasPrefix(ref, "src:") {
			lookupSet[ref] = struct{}{}
		}
	}
	lookups := sortedMapKeys(lookupSet)

	obsSet := make(map[string]struct{})
	matchedRefs := make(map[string]struct{}, len(lookups))
	supHashSet := make(map[string]struct{})
	repoSet := make(map[string]struct{})
	wtSet := make(map[string]struct{})
	taskSet := make(map[string]struct{})
	instSet := make(map[string]struct{})
	sessSet := make(map[string]struct{})

	addNonEmpty := func(dst map[string]struct{}, v string) {
		if v != "" {
			dst[v] = struct{}{}
		}
	}
	for _, id := range opts.ExtraSourceInstanceIDs {
		addNonEmpty(instSet, id)
	}
	for _, id := range opts.ExtraSessionIDs {
		addNonEmpty(sessSet, id)
	}

	for start := 0; start < len(lookups); start += scopeBatchSize {
		chunk := lookups[start:min(start+scopeBatchSize, len(lookups))]
		ph := placeholders(len(chunk))
		q := `SELECT source_observation_id, source_receipt_id, source_instance_id, ` +
			`source_session_ref, repository_id, worktree_id, task_id, suppression_ref_hash ` +
			`FROM source_records ` +
			`WHERE source_observation_id IN (` + ph + `) OR source_receipt_id IN (` + ph + `)`
		args := make([]any, 0, len(chunk)*2)
		for range 2 {
			for _, id := range chunk {
				args = append(args, id)
			}
		}
		if err := sqliteutil.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			obsID := stmt.ColumnText(0)
			recID := stmt.ColumnText(1)
			addNonEmpty(obsSet, obsID)
			addNonEmpty(matchedRefs, obsID)
			addNonEmpty(matchedRefs, recID)
			addNonEmpty(instSet, stmt.ColumnText(2))
			addNonEmpty(sessSet, stmt.ColumnText(3))
			if v := scanNullText(stmt, 4); v != nil {
				addNonEmpty(repoSet, *v)
			}
			if v := scanNullText(stmt, 5); v != nil {
				addNonEmpty(wtSet, *v)
			}
			if v := scanNullText(stmt, 6); v != nil {
				addNonEmpty(taskSet, *v)
			}
			if v := scanNullText(stmt, 7); v != nil {
				addNonEmpty(supHashSet, *v)
			}
			return nil
		}, args...); err != nil {
			return nil, err
		}
	}

	for _, ref := range lookups {
		if _, ok := matchedRefs[ref]; !ok {
			res.MissingRefs = append(res.MissingRefs, ref)
		}
	}

	supHashes := sortedMapKeys(supHashSet)
	for start := 0; start < len(supHashes); start += scopeBatchSize {
		chunk := supHashes[start:min(start+scopeBatchSize, len(supHashes))]
		q := `SELECT EXISTS (SELECT 1 FROM suppression_hashes WHERE ref_hash IN (` +
			placeholders(len(chunk)) + `))`
		n, err := querySingleInt64(conn, q, stringsToAnyArgs(chunk)...)
		if err != nil {
			return nil, err
		}
		if n != 0 {
			res.Suppressed = true
			break
		}
	}

	if !opts.SkipSessionCheck {
		querySessionsByCol := func(col string, keys []string) error {
			for start := 0; start < len(keys); start += scopeBatchSize {
				chunk := keys[start:min(start+scopeBatchSize, len(keys))]
				q := `SELECT body_state, access_decision, resolved_repository_id, ` +
					`resolved_worktree_id, prospective_repository_id, ` +
					`prospective_worktree_id, metadata_json ` +
					`FROM sessions WHERE ` + col + ` IN (` + placeholders(len(chunk)) + `)`
				if err := sqliteutil.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
					bodyState := stmt.ColumnText(0)
					accDec := ""
					if v := scanNullText(stmt, 1); v != nil {
						accDec = *v
					}
					if IsSessionBlocked(bodyState, accDec) {
						res.SessionBlocked = true
					}
					for _, colIdx := range []int{2, 4} {
						if v := scanNullText(stmt, colIdx); v != nil {
							addNonEmpty(repoSet, *v)
						}
					}
					for _, colIdx := range []int{3, 5} {
						if v := scanNullText(stmt, colIdx); v != nil {
							addNonEmpty(wtSet, *v)
						}
					}
					if raw := stmt.ColumnText(6); raw != "" {
						var meta struct {
							RepositoryReadRestrictions []string `json:"repository_read_restrictions"`
						}
						if json.Unmarshal([]byte(raw), &meta) == nil {
							for _, rid := range meta.RepositoryReadRestrictions {
								addNonEmpty(repoSet, rid)
							}
						}
					}
					return nil
				}, stringsToAnyArgs(chunk)...); err != nil {
					return err
				}
			}
			return nil
		}

		instIDs := sortedMapKeys(instSet)
		sessIDs := sortedMapKeys(sessSet)
		if len(instIDs) > 0 {
			if err := querySessionsByCol("source_key", instIDs); err != nil {
				return nil, err
			}
			if err := querySessionsByCol("source_instance_id", instIDs); err != nil {
				return nil, err
			}
		}
		if len(sessIDs) > 0 {
			if err := querySessionsByCol("session_id", sessIDs); err != nil {
				return nil, err
			}
		}
	}

	res.ObservationIDs = sortedMapKeys(obsSet)
	res.SuppressionHashes = supHashes
	res.Repos = sortedMapKeys(repoSet)
	res.Worktrees = sortedMapKeys(wtSet)
	res.Tasks = sortedMapKeys(taskSet)
	res.SourceInstanceIDs = sortedMapKeys(instSet)
	res.SessionIDs = sortedMapKeys(sessSet)
	res.Blocked = res.Suppressed || res.SessionBlocked ||
		(opts.FailOnMissingObs && len(res.MissingRefs) > 0)
	return res, nil
}

// MarkRepositoryTrustRevoked atomically marks repoID as sticky trust_revoked=true:
// it skips purged, missing, or already-revoked repositories (returning updated=false),
// bumps RepositoryRevision/PredecessorRevision, sets RecordedAtUS, and patches
// PayloadJSON (both top-level trust_revoked/repository_revision/predecessor_revision
// and nested capability_state.trust_revoked) consistently in one write.
func (tx *Tx) MarkRepositoryTrustRevoked(repoID string, recordedAtUS int64) (bool, error) {
	if repoID == "" {
		return false, nil
	}
	purged, err := tx.IsRepositoryPurged(repoID)
	if err != nil || purged {
		return false, err
	}
	row, err := tx.GetRepository(repoID)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if row.TrustRevoked {
		return false, nil
	}

	prevRev := row.RepositoryRevision
	row.PredecessorRevision = &prevRev
	row.RepositoryRevision = prevRev + 1
	row.TrustRevoked = true
	if recordedAtUS <= 0 && tx.store != nil {
		recordedAtUS = tx.store.nowUS()
	}
	if recordedAtUS > 0 {
		row.RecordedAtUS = recordedAtUS
	}
	row.UpdatedSeq = tx.seq

	if row.PayloadJSON != "" {
		var parsed map[string]any
		if json.Unmarshal([]byte(row.PayloadJSON), &parsed) == nil && parsed != nil {
			parsed["trust_revoked"] = true
			parsed["repository_revision"] = row.RepositoryRevision
			parsed["predecessor_revision"] = prevRev
			if row.RecordedAtUS > 0 {
				parsed["recorded_at_us"] = row.RecordedAtUS
			}
			cs, _ := parsed["capability_state"].(map[string]any)
			if cs == nil {
				cs = make(map[string]any, 1)
			}
			cs["trust_revoked"] = true
			parsed["capability_state"] = cs
			if raw, mErr := codec.MarshalCanonical(parsed); mErr == nil {
				row.PayloadJSON = string(raw)
			} else if raw, mErr := json.Marshal(parsed); mErr == nil {
				row.PayloadJSON = string(raw)
			}
		}
	}

	if err := tx.UpsertRepository(*row); err != nil {
		return false, err
	}
	return true, nil
}
