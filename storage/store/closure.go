package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"github.com/ncruces/go-sqlite3"
)

const scopeBatchSize = 64

// UnresolvedWorktrees lists worktrees absent from the worktrees table;
// StrictUnresolvedWorktrees is the subset that appeared without a direct sibling repository ID.
type TaskScopeClosure struct {
	Repos                     []string
	Worktrees                 []string
	UnresolvedWorktrees       []string
	StrictUnresolvedWorktrees []string
}

type RepositoryGateState struct {
	Repository *Repository
	Purged     bool
}

func (s RepositoryGateState) Blocked() bool {
	return s.Purged || s.Repository == nil || s.Repository.UserDisabled || s.Repository.TrustRevoked
}

type SourceRefsScopeOpts struct {
	FailOnMissingObs       bool
	SkipSessionCheck       bool
	ExtraSourceInstanceIDs []string
	ExtraSessionIDs        []string
}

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

type SourceRefClosure struct {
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
	ObjectDeleted     bool
	RepoBlocked       bool
	Blocked           bool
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

func ResolveWorktreeReposBatch(
	ctx context.Context,
	r Reader,
	worktreeIDs []string,
) (map[string][]string, error) {
	out := make(map[string][]string)
	unique := uniqueStrings(worktreeIDs)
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
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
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
		}, stringsToAny(chunk)...); err != nil {
			return nil, err
		}
	}
	for wtID, rset := range sets {
		out[wtID] = sortedKeys(rset)
	}
	return out, nil
}

func (r *ReadTx) ResolveWorktreeReposBatch(
	ctx context.Context,
	worktreeIDs []string,
) (map[string][]string, error) {
	if ctx == nil {
		ctx = r.ctx
	}
	return ResolveWorktreeReposBatch(ctx, r, worktreeIDs)
}

func ResolveTaskScopeClosures(
	ctx context.Context,
	r Reader,
	taskIDs []string,
) (map[string]TaskScopeClosure, error) {
	out := make(map[string]TaskScopeClosure)
	unique := uniqueStrings(taskIDs)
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

		workQ := `SELECT task_id, repository_id, worktree_id FROM workstreams WHERE task_id IN (` + ph + `)
			UNION
			SELECT task_id, repository_id, worktree_id FROM work_episodes WHERE task_id IN (` + ph + `)
			UNION
			SELECT primary_task_id, repository_id, worktree_id FROM work_bindings WHERE primary_task_id IN (` + ph + `)`
		workArgs := make([]any, 0, len(chunk)*3)
		for range 3 {
			for _, tid := range chunk {
				workArgs = append(workArgs, tid)
			}
		}
		if err := sqlite.ForEach(conn, workQ, func(stmt *sqlite3.Stmt) error {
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

		taskQ := `SELECT task_id, payload_json FROM tasks WHERE task_id IN (` + ph + `)`
		if err := sqlite.ForEach(conn, taskQ, func(stmt *sqlite3.Stmt) error {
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
		}, stringsToAny(chunk)...); err != nil {
			return nil, err
		}
	}

	var reposByWt map[string][]string
	if len(allWts) > 0 {
		reposByWt, err = ResolveWorktreeReposBatch(ctx, r, sortedKeys(allWts))
		if err != nil {
			return nil, err
		}
	}

	for tid, acc := range accs {
		wts := sortedKeys(acc.wts)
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
			Repos:                     sortedKeys(acc.repos),
			Worktrees:                 wts,
			UnresolvedWorktrees:       unresolved,
			StrictUnresolvedWorktrees: strictUnresolved,
		}
	}
	return out, nil
}

func (r *ReadTx) ResolveTaskScopeClosures(
	ctx context.Context,
	taskIDs []string,
) (map[string]TaskScopeClosure, error) {
	if ctx == nil {
		ctx = r.ctx
	}
	return ResolveTaskScopeClosures(ctx, r, taskIDs)
}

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

func BlockedRepositories(r Reader, repoIDs []string) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	unique := uniqueStrings(repoIDs)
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
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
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

func (r *ReadTx) BlockedRepositories(repoIDs []string) (map[string]struct{}, error) {
	return BlockedRepositories(r, repoIDs)
}

func AnyRepositoryBlocked(r Reader, repoIDs []string) (bool, error) {
	unique := uniqueStrings(repoIDs)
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

func GetRepositoryGateStates(r Reader, repoIDs []string) (map[string]RepositoryGateState, error) {
	out := make(map[string]RepositoryGateState)
	unique := uniqueStrings(repoIDs)
	if r == nil || r.Conn() == nil || len(unique) == 0 {
		return out, nil
	}
	conn := r.Conn()
	for start := 0; start < len(unique); start += scopeBatchSize {
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		ph := placeholders(len(chunk))
		args := stringsToAny(chunk)

		qRepo := `
			SELECT repository_id, repository_revision, predecessor_revision, derived_from,
			       object_format, common_dir_dev, common_dir_ino, current_path,
			       user_disabled, trust_revoked, revalidated_inventory_id,
			       recorded_at_us, updated_seq, payload_json
			FROM repositories
			WHERE repository_id IN (` + ph + `)`
		if err := sqlite.ForEach(conn, qRepo, func(stmt *sqlite3.Stmt) error {
			repo := scanRepository(stmt)
			st := out[repo.RepositoryID]
			st.Repository = &repo
			out[repo.RepositoryID] = st
			return nil
		}, args...); err != nil {
			return nil, err
		}

		qPurge := `SELECT repository_id FROM scope_purges WHERE repository_id IN (` + ph + `)`
		if err := sqlite.ForEach(conn, qPurge, func(stmt *sqlite3.Stmt) error {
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

func (r *ReadTx) GetRepositoryGateStates(repoIDs []string) (map[string]RepositoryGateState, error) {
	return GetRepositoryGateStates(r, repoIDs)
}

func LoadRepositoryGateState(r Reader, repoID string) (RepositoryGateState, error) {
	if r == nil || r.Conn() == nil || repoID == "" {
		return RepositoryGateState{}, nil
	}
	states, err := GetRepositoryGateStates(r, []string{repoID})
	if err != nil {
		return RepositoryGateState{}, err
	}
	return states[repoID], nil
}

func (r *ReadTx) LoadRepositoryGateState(repoID string) (RepositoryGateState, error) {
	return LoadRepositoryGateState(r, repoID)
}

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

func (r *ReadTx) IsObjectDeleted(kind, id string) (bool, error) {
	return IsObjectDeleted(r, kind, id)
}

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
	lookups := sortedKeys(lookupSet)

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
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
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

	supHashes := sortedKeys(supHashSet)
	for start := 0; start < len(supHashes); start += scopeBatchSize {
		chunk := supHashes[start:min(start+scopeBatchSize, len(supHashes))]
		q := `SELECT EXISTS (SELECT 1 FROM suppression_hashes WHERE ref_hash IN (` +
			placeholders(len(chunk)) + `))`
		n, err := querySingleInt64(conn, q, stringsToAny(chunk)...)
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
				if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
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
				}, stringsToAny(chunk)...); err != nil {
					return err
				}
			}
			return nil
		}

		instIDs := sortedKeys(instSet)
		sessIDs := sortedKeys(sessSet)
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

	res.ObservationIDs = sortedKeys(obsSet)
	res.SuppressionHashes = supHashes
	res.Repos = sortedKeys(repoSet)
	res.Worktrees = sortedKeys(wtSet)
	res.Tasks = sortedKeys(taskSet)
	res.SourceInstanceIDs = sortedKeys(instSet)
	res.SessionIDs = sortedKeys(sessSet)
	res.Blocked = res.Suppressed || res.SessionBlocked ||
		(opts.FailOnMissingObs && len(res.MissingRefs) > 0)
	return res, nil
}

func isParsableRef[T any](ref string, parse func(string) (T, error)) bool {
	_, err := parse(ref)
	return err == nil
}

func ResolveSourceRefsClosure(
	ctx context.Context,
	r Reader,
	refs []string,
) (SourceRefClosure, error) {
	var res SourceRefClosure
	if len(refs) == 0 {
		return res, nil
	}
	restore, err := bindReaderCtx(ctx, r)
	if err != nil {
		return res, err
	}
	defer restore()
	if r == nil || r.Conn() == nil {
		return res, nil
	}
	conn := r.Conn()

	var (
		sourceRefs []string
		atomIDs    []string
		procIDs    []string
		coreIDs    []string
		propIDs    []string
		digestIDs  []string
		revSet     = make(map[string]struct{})
		repoSet    = make(map[string]struct{})
		wtSet      = make(map[string]struct{})
		taskSet    = make(map[string]struct{})
	)
	for _, ref := range refs {
		if ref == "" {
			continue
		}
		if ev, parseErr := model.ParseEvidenceCandidateRef(ref); parseErr == nil {
			sourceRefs = append(sourceRefs, ev.ObservationID.String())
			continue
		}
		switch {
		case isParsableRef(ref, model.ParseSourceObservationID), isParsableRef(ref, model.ParseSourceReceiptID):
			sourceRefs = append(sourceRefs, ref)
		case isParsableRef(ref, model.ParseAtomID):
			atomIDs = append(atomIDs, ref)
		case isParsableRef(ref, model.ParseProcedureID):
			procIDs = append(procIDs, ref)
		case isParsableRef(ref, model.ParseCoreMembershipID):
			coreIDs = append(coreIDs, ref)
		case isParsableRef(ref, model.ParseRevisionProposalID):
			propIDs = append(propIDs, ref)
		case isParsableRef(ref, model.ParseSemanticDigestID):
			digestIDs = append(digestIDs, ref)
		case isParsableRef(ref, model.ParseRepositoryID):
			repoSet[ref] = struct{}{}
		case isParsableRef(ref, model.ParseWorktreeID):
			wtSet[ref] = struct{}{}
		case isParsableRef(ref, model.ParseTaskID):
			taskSet[ref] = struct{}{}
		case isParsableRef(ref, model.ParseRevisionID):
			revSet[ref] = struct{}{}
		}
	}

	if len(sourceRefs) > 0 {
		srcScope, err := InspectSourceRefsScope(r, sourceRefs, SourceRefsScopeOpts{})
		if err != nil {
			return res, err
		}
		res.ObservationIDs = srcScope.ObservationIDs
		res.SuppressionHashes = srcScope.SuppressionHashes
		res.SourceInstanceIDs = srcScope.SourceInstanceIDs
		res.SessionIDs = srcScope.SessionIDs
		res.MissingRefs = srcScope.MissingRefs
		res.Suppressed = srcScope.Suppressed
		res.SessionBlocked = srcScope.SessionBlocked
		for _, id := range srcScope.Repos {
			repoSet[id] = struct{}{}
		}
		for _, id := range srcScope.Worktrees {
			wtSet[id] = struct{}{}
		}
		for _, id := range srcScope.Tasks {
			taskSet[id] = struct{}{}
		}
	}

	propIDs = uniqueStrings(propIDs)
	if len(propIDs) > 0 {
		if err := forEachChunk(propIDs, scopeBatchSize, func(chunk []string) error {
			q := `SELECT target_kind, target_id, base_revision_id, repository_id, worktree_id, task_id ` +
				`FROM proposals WHERE proposal_id IN (` + placeholders(len(chunk)) + `)`
			return sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
				kind := stmt.ColumnText(0)
				if tid := scanNullText(stmt, 1); tid != nil && *tid != "" {
					switch kind {
					case "atom":
						atomIDs = append(atomIDs, *tid)
					case "procedure":
						procIDs = append(procIDs, *tid)
					case "core_membership":
						coreIDs = append(coreIDs, *tid)
					}
				}
				if base := scanNullText(stmt, 2); base != nil && *base != "" {
					revSet[*base] = struct{}{}
				}
				if rp := scanNullText(stmt, 3); rp != nil && *rp != "" {
					repoSet[*rp] = struct{}{}
				}
				if wt := scanNullText(stmt, 4); wt != nil && *wt != "" {
					wtSet[*wt] = struct{}{}
				}
				if tk := scanNullText(stmt, 5); tk != nil && *tk != "" {
					taskSet[*tk] = struct{}{}
				}
				return nil
			}, stringsToAny(chunk)...)
		}); err != nil {
			return res, err
		}
	}

	atomIDs = uniqueStrings(atomIDs)
	procIDs = uniqueStrings(procIDs)
	coreIDs = uniqueStrings(coreIDs)
	digestIDs = uniqueStrings(digestIDs)

	for _, chk := range []struct {
		kind string
		ids  []string
	}{
		{"atom", atomIDs},
		{"procedure", procIDs},
		{"core_membership", coreIDs},
	} {
		if len(chk.ids) == 0 || res.ObjectDeleted {
			continue
		}
		del, err := anyObjectDeletedBatch(conn, chk.kind, chk.ids)
		if err != nil {
			return res, err
		}
		if del {
			res.ObjectDeleted = true
		}
	}

	if err := collectScopedTableRefs(conn, "atoms", "atom_id", atomIDs, true, repoSet, wtSet, taskSet); err != nil {
		return res, err
	}
	if err := collectScopedTableRefs(conn, "procedures", "procedure_id", procIDs, false, repoSet, wtSet, nil); err != nil {
		return res, err
	}
	if err := collectCoreMembershipRefs(conn, "core_membership_id", coreIDs, revSet, repoSet); err != nil {
		return res, err
	}
	if err := collectScopedTableRefs(
		conn, "semantic_digests", "semantic_digest_id", digestIDs, true, repoSet, wtSet, taskSet,
	); err != nil {
		return res, err
	}

	if len(revSet) > 0 {
		revList := sortedKeys(revSet)
		if err := collectCoreMembershipRefs(conn, "membership_revision_id", revList, revSet, repoSet); err != nil {
			return res, err
		}
		if !res.ObjectDeleted {
			del, err := anyExactRevisionDeleted(conn, revSet)
			if err != nil {
				return res, err
			}
			if del {
				res.ObjectDeleted = true
			}
		}
		revList = sortedKeys(revSet)
		if err := collectScopedTableRefs(conn, "atoms", "revision_id", revList, true, repoSet, wtSet, taskSet); err != nil {
			return res, err
		}
		if err := collectScopedTableRefs(conn, "procedures", "revision_id", revList, false, repoSet, wtSet, nil); err != nil {
			return res, err
		}
	}

	if len(taskSet) > 0 {
		closures, err := ResolveTaskScopeClosures(ctx, r, sortedKeys(taskSet))
		if err != nil {
			return res, err
		}
		for _, cl := range closures {
			for _, id := range cl.Repos {
				repoSet[id] = struct{}{}
			}
			for _, id := range cl.Worktrees {
				wtSet[id] = struct{}{}
			}
		}
	}
	if len(wtSet) > 0 {
		wtRepos, err := ResolveWorktreeReposBatch(ctx, r, sortedKeys(wtSet))
		if err != nil {
			return res, err
		}
		for _, repos := range wtRepos {
			for _, id := range repos {
				repoSet[id] = struct{}{}
			}
		}
	}

	res.Repos = sortedKeys(repoSet)
	res.Worktrees = sortedKeys(wtSet)
	res.Tasks = sortedKeys(taskSet)
	if len(res.Repos) > 0 {
		repoBlocked, err := AnyRepositoryBlocked(r, res.Repos)
		if err != nil {
			return res, err
		}
		res.RepoBlocked = repoBlocked
	}
	res.Blocked = res.Suppressed || res.SessionBlocked || res.ObjectDeleted || res.RepoBlocked
	return res, nil
}

func (r *ReadTx) ResolveSourceRefsClosure(ctx context.Context, refs []string) (SourceRefClosure, error) {
	if ctx == nil {
		ctx = r.ctx
	}
	return ResolveSourceRefsClosure(ctx, r, refs)
}

func anyObjectDeletedBatch(conn *sqlite3.Conn, kind string, ids []string) (bool, error) {
	found := false
	err := forEachChunk(ids, scopeBatchSize, func(chunk []string) error {
		if found {
			return nil
		}
		args := append([]any{kind}, stringsToAny(chunk)...)
		q := `SELECT EXISTS (SELECT 1 FROM object_deletions WHERE target_kind = ? AND target_id IN (` +
			placeholders(len(chunk)) + `))`
		n, err := querySingleInt64(conn, q, args...)
		if err != nil {
			return err
		}
		if n != 0 {
			found = true
		}
		return nil
	})
	return found, err
}

func anyExactRevisionDeleted(conn *sqlite3.Conn, revSet map[string]struct{}) (bool, error) {
	if len(revSet) == 0 {
		return false, nil
	}
	deleted := false
	err := sqlite.ForEach(conn, `SELECT exact_revision_ids_json FROM object_deletions`, func(stmt *sqlite3.Stmt) error {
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
	})
	return deleted, err
}

func collectScopedTableRefs(
	conn *sqlite3.Conn,
	table, idCol string,
	ids []string,
	hasTask bool,
	repoSet, wtSet, taskSet map[string]struct{},
) error {
	if len(ids) == 0 {
		return nil
	}
	selectCols := `repository_id, worktree_id`
	whereNonNull := `repository_id IS NOT NULL OR worktree_id IS NOT NULL`
	if hasTask {
		selectCols += `, task_id`
		whereNonNull += ` OR task_id IS NOT NULL`
	}
	return forEachChunk(ids, scopeBatchSize, func(chunk []string) error {
		q := `SELECT ` + selectCols + ` FROM ` + table +
			` WHERE ` + idCol + ` IN (` + placeholders(len(chunk)) + `) AND (` + whereNonNull + `)`
		return sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			if rp := scanNullText(stmt, 0); rp != nil && *rp != "" {
				repoSet[*rp] = struct{}{}
			}
			if wt := scanNullText(stmt, 1); wt != nil && *wt != "" {
				wtSet[*wt] = struct{}{}
			}
			if hasTask && taskSet != nil {
				if tk := scanNullText(stmt, 2); tk != nil && *tk != "" {
					taskSet[*tk] = struct{}{}
				}
			}
			return nil
		}, stringsToAny(chunk)...)
	})
}

func collectCoreMembershipRefs(
	conn *sqlite3.Conn,
	idCol string,
	ids []string,
	revSet, repoSet map[string]struct{},
) error {
	if len(ids) == 0 {
		return nil
	}
	return forEachChunk(ids, scopeBatchSize, func(chunk []string) error {
		q := `SELECT repository_id, atom_revision_id FROM core_memberships ` +
			`WHERE ` + idCol + ` IN (` + placeholders(len(chunk)) + `)`
		return sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			if rp := scanNullText(stmt, 0); rp != nil && *rp != "" {
				repoSet[*rp] = struct{}{}
			}
			if rev := stmt.ColumnText(1); rev != "" {
				revSet[rev] = struct{}{}
			}
			return nil
		}, stringsToAny(chunk)...)
	})
}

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
