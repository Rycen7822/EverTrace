package ops

import (
	"context"
	"encoding/json"
	"errors"
	"sort"

	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

type expObject struct {
	StableKey    string
	Kind         string
	ObjectID     string
	RevisionID   string
	RepositoryID *string
	WorktreeID   *string
	TaskID       *string
	WorkstreamID *string
	Lifecycle    *string
	Publication  *string
	Support      *string
	UpdatedSeq   int64
	PayloadJSON  string
	SourceRec    *store.SourceRecord
}

type expDepRef struct {
	ref    string
	strict bool
}

type expTombstones struct {
	deletedTargets map[string]struct{}
	deletedIDs     map[string]struct{}
	deletedRevs    map[string]struct{}
	purgedRepos    map[string]struct{}
	suppressedRefs map[string]struct{}
}

func (t *expTombstones) isRefBlocked(ref string) bool {
	if _, ok := t.purgedRepos[ref]; ok {
		return true
	}
	if _, ok := t.deletedIDs[ref]; ok {
		return true
	}
	if _, ok := t.deletedRevs[ref]; ok {
		return true
	}
	return false
}

func expLoadTombstones(rx *store.ReadTx) (*expTombstones, error) {
	dels, err := rx.ListObjectDeletions()
	if err != nil {
		return nil, expFailure{kind: expFailCorrupt, msg: err.Error()}
	}
	purges, err := rx.ListScopePurges()
	if err != nil {
		return nil, expFailure{kind: expFailCorrupt, msg: err.Error()}
	}
	supps, err := rx.ListSuppressionHashes()
	if err != nil {
		return nil, expFailure{kind: expFailCorrupt, msg: err.Error()}
	}
	out := &expTombstones{
		deletedTargets: make(map[string]struct{}, len(dels)),
		deletedIDs:     make(map[string]struct{}, len(dels)),
		deletedRevs:    make(map[string]struct{}, len(dels)),
		purgedRepos:    make(map[string]struct{}, len(purges)),
		suppressedRefs: make(map[string]struct{}, len(supps)),
	}
	for _, d := range dels {
		out.deletedTargets[d.TargetKind+":"+d.TargetID] = struct{}{}
		if d.TargetID != "" {
			out.deletedIDs[d.TargetID] = struct{}{}
		}
		if d.ExactRevisionIDsJSON != "" {
			var revs []string
			if err := json.Unmarshal([]byte(d.ExactRevisionIDsJSON), &revs); err != nil {
				return nil, expFailure{kind: expFailCorrupt, msg: "corrupt object_deletions exact_revision_ids_json"}
			}
			for _, r := range revs {
				if r != "" {
					out.deletedRevs[r] = struct{}{}
				}
			}
		}
		if d.PayloadJSON != "" {
			var lp struct {
				DefaultRetrievalSuppressionRefHashes []string `json:"default_retrieval_suppression_ref_hashes"`
			}
			if json.Unmarshal([]byte(d.PayloadJSON), &lp) == nil {
				for _, h := range lp.DefaultRetrievalSuppressionRefHashes {
					if h != "" {
						out.suppressedRefs[h] = struct{}{}
					}
				}
			}
		}
	}
	for _, p := range purges {
		if p.RepositoryID != "" {
			out.purgedRepos[p.RepositoryID] = struct{}{}
		}
	}
	for _, sh := range supps {
		if sh.RefHash != "" {
			out.suppressedRefs[sh.RefHash] = struct{}{}
		}
	}
	return out, nil
}

type expSnapshot struct {
	frontier       uint64
	objects        []expObject
	dependencies   map[string][]expObject
	extraRepos     map[string]struct{}
	deletedTargets map[string]struct{}
	deletedIDs     map[string]struct{}
	deletedRevs    map[string]struct{}
	purgedRepos    map[string]struct{}
	suppressedRefs map[string]struct{}
}

func (s *Service) expResolveSelection(ctx context.Context, selections []ipc.HumanExportSelection) (*expSnapshot, error) {
	snap := &expSnapshot{
		dependencies: make(map[string][]expObject),
		extraRepos:   make(map[string]struct{}),
	}

	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return expFailure{kind: expFailIO, msg: err.Error()}
		}
		snap.frontier = opsUint64(meta.SeqCounter)

		ts, err := expLoadTombstones(rx)
		if err != nil {
			return err
		}
		snap.deletedTargets = ts.deletedTargets
		snap.deletedIDs = ts.deletedIDs
		snap.deletedRevs = ts.deletedRevs
		snap.purgedRepos = ts.purgedRepos
		snap.suppressedRefs = ts.suppressedRefs
		hasPurged := len(ts.purgedRepos) > 0

		byKey := make(map[string]expObject, len(selections))
		orderKeys := make([]string, 0, len(selections))
		charged := make(map[string]struct{})
		expandedObjs := make(map[string]struct{})
		remainingMeta := uint64(expMaxMetadataBytes)
		pendingRefs := make([]expDepRef, 0)

		for _, sel := range selections {
			if err := ctx.Err(); err != nil {
				return expFailure{kind: expFailLimit, msg: "export deadline expired"}
			}
			if !opsValidWireRef(sel.ObjectRef) {
				return expFailure{kind: expFailDenied, msg: "invalid object_ref"}
			}
			if sel.ExpectedRevisionRef != nil && !opsValidWireRef(*sel.ExpectedRevisionRef) {
				return expFailure{kind: expFailDenied, msg: "invalid expected_revision_ref"}
			}
			if ts.isRefBlocked(sel.ObjectRef) {
				return expFailure{kind: expFailDenied, msg: "selected object deleted or purged"}
			}

			obj, err := expLookupCurrentObject(rx, sel.ObjectRef)
			if err != nil {
				return err
			}
			if sel.ExpectedRevisionRef != nil && obj.RevisionID != *sel.ExpectedRevisionRef {
				return expFailure{kind: expFailConflict, msg: "expected_revision_ref mismatch"}
			}
			if err := expChargeMeta(obj, charged, &remainingMeta); err != nil {
				return err
			}
			if _, seen := byKey[obj.StableKey]; !seen {
				byKey[obj.StableKey] = obj
				orderKeys = append(orderKeys, obj.StableKey)
			}
			expandedObjs[obj.StableKey+"@"+obj.RevisionID] = struct{}{}
			deps, err := expDirectDependencies(rx, obj, snap.extraRepos, hasPurged)
			if err != nil {
				return err
			}
			pendingRefs = append(pendingRefs, deps...)
		}

		visited := make(map[string]bool)
		for len(pendingRefs) > 0 {
			if err := ctx.Err(); err != nil {
				return expFailure{kind: expFailLimit, msg: "export deadline expired"}
			}
			item := pendingRefs[0]
			pendingRefs = pendingRefs[1:]
			ref := item.ref
			if ref == "" {
				continue
			}
			if ts.isRefBlocked(ref) {
				return expFailure{kind: expFailDenied, msg: "dependency object deleted or purged"}
			}
			if doneStrict, seen := visited[ref]; seen {
				if doneStrict || !item.strict {
					continue
				}
				return expFailure{kind: expFailDenied, msg: "referenced dependency unavailable or purged"}
			}
			if len(visited) >= expMaxDependencies {
				return expFailure{kind: expFailLimit, msg: "dependency count limit exceeded"}
			}
			visited[ref] = item.strict

			depObj, found, err := expLookupAnyObjectOptional(rx, ref)
			if err != nil {
				return err
			}
			if !found {
				if item.strict {
					return expFailure{kind: expFailDenied, msg: "referenced dependency unavailable or purged"}
				}
				snap.dependencies[ref] = nil
				continue
			}
			visited[ref] = true
			if err := expChargeMeta(depObj, charged, &remainingMeta); err != nil {
				return err
			}
			snap.dependencies[ref] = []expObject{depObj}

			expKey := depObj.StableKey + "@" + depObj.RevisionID
			if _, already := expandedObjs[expKey]; !already {
				expandedObjs[expKey] = struct{}{}
				nextDeps, err := expDirectDependencies(rx, depObj, snap.extraRepos, hasPurged)
				if err != nil {
					return err
				}
				pendingRefs = append(pendingRefs, nextDeps...)
			}
		}

		sort.Strings(orderKeys)
		snap.objects = make([]expObject, 0, len(orderKeys))
		for _, k := range orderKeys {
			snap.objects = append(snap.objects, byKey[k])
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return snap, nil
}

func expChargeMeta(obj expObject, charged map[string]struct{}, remaining *uint64) error {
	if _, ok := charged[obj.StableKey]; !ok {
		if len(charged) >= expMaxDependencies {
			return expFailure{kind: expFailLimit, msg: "metadata row limit exceeded"}
		}
		charged[obj.StableKey] = struct{}{}
	}
	n := uint64(len(obj.PayloadJSON))
	if n > *remaining {
		return expFailure{kind: expFailLimit, msg: "metadata byte budget exceeded"}
	}
	*remaining -= n
	return nil
}

func (s *Service) expCheckAccess(ctx context.Context, snap *expSnapshot) error {
	repoSet := make(map[model.RepositoryID]struct{})
	addRepoStr := func(raw string) error {
		if raw == "" {
			return nil
		}
		if _, purged := snap.purgedRepos[raw]; purged {
			return expFailure{kind: expFailDenied, msg: "repository purged"}
		}
		rid, err := model.ParseRepositoryID(raw)
		if err != nil {
			return expFailure{kind: expFailCorrupt, msg: "corrupt repository_id"}
		}
		repoSet[rid] = struct{}{}
		return nil
	}
	checkOne := func(obj expObject) error {
		if obj.Kind == "atom" || obj.Kind == "procedure" || obj.Kind == "core_membership" {
			if _, deleted := snap.deletedTargets[obj.Kind+":"+obj.ObjectID]; deleted {
				return expFailure{kind: expFailDenied, msg: "object deleted"}
			}
		}
		if _, deleted := snap.deletedIDs[obj.ObjectID]; deleted {
			return expFailure{kind: expFailDenied, msg: "object deleted"}
		}
		if _, deleted := snap.deletedRevs[obj.RevisionID]; deleted {
			return expFailure{kind: expFailDenied, msg: "object revision deleted"}
		}
		if obj.RepositoryID != nil {
			if err := addRepoStr(*obj.RepositoryID); err != nil {
				return err
			}
		}
		if obj.SourceRec != nil && obj.SourceRec.SuppressionRefHash != nil {
			if _, supp := snap.suppressedRefs[*obj.SourceRec.SuppressionRefHash]; supp {
				return expFailure{kind: expFailDenied, msg: "source observation suppressed"}
			}
		}
		return nil
	}

	for _, obj := range snap.objects {
		if err := checkOne(obj); err != nil {
			return err
		}
	}
	for _, list := range snap.dependencies {
		for _, obj := range list {
			if err := checkOne(obj); err != nil {
				return err
			}
		}
	}
	for repoStr := range snap.extraRepos {
		if err := addRepoStr(repoStr); err != nil {
			return err
		}
	}

	if len(repoSet) == 0 {
		return nil
	}
	repoIDs := make([]model.RepositoryID, 0, len(repoSet))
	for rid := range repoSet {
		repoIDs = append(repoIDs, rid)
	}
	sort.Slice(repoIDs, func(i, j int) bool { return repoIDs[i] < repoIDs[j] })
	blocked, err := s.assessBlockedRepositories(ctx, repoIDs)
	if err != nil {
		return expFailure{kind: expFailCorrupt, msg: err.Error()}
	}
	if len(blocked) > 0 {
		return expFailure{kind: expFailDenied, msg: "repository read restricted"}
	}
	return nil
}

func expContractSupportRefs(conn *sqlite3.Conn, successorRev string) ([]string, error) {
	rawContracts, err := opsQueryStrings(conn,
		`SELECT contract_json FROM support_contracts WHERE successor_ref = ?`, successorRev)
	if err != nil {
		return nil, expFailure{kind: expFailIO, msg: err.Error()}
	}
	var refs []string
	for _, cj := range rawContracts {
		var p govSupportContractPayloadJSON
		if json.Unmarshal([]byte(cj), &p) == nil {
			refs = append(refs, p.SupportRevisionRefs...)
		}
	}
	return refs, nil
}

func expIsProcedureSupportRepair(
	conn *sqlite3.Conn,
	obj expObject,
	parentRev string,
	childSupport []string,
) (bool, error) {
	if obj.Kind != "procedure" || obj.RepositoryID != nil || obj.Support == nil ||
		*obj.Support != "valid" || len(childSupport) == 0 {
		return false, nil
	}
	type parentRow struct {
		procID      string
		repoID      *string
		payloadJSON string
	}
	pr, err := sqlite.QueryOne(conn,
		`SELECT procedure_id, repository_id, payload_json FROM procedures WHERE revision_id = ?`,
		func(stmt *sqlite3.Stmt) (parentRow, error) {
			return parentRow{
				procID:      stmt.ColumnText(0),
				repoID:      sqlite.ScanNullText(stmt, 1),
				payloadJSON: stmt.ColumnText(2),
			}, nil
		}, parentRev)
	if errors.Is(err, sqlite.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, expFailure{kind: expFailIO, msg: err.Error()}
	}
	if pr.procID != obj.ObjectID || pr.repoID != nil {
		return false, nil
	}
	var parentParsed govProcedurePayloadJSON
	if json.Unmarshal([]byte(pr.payloadJSON), &parentParsed) != nil {
		return false, nil
	}
	parentSup := parentParsed.Draft.SupportRevisionRefs
	if len(parentSup) == 0 {
		parentSup = parentParsed.SupportRevisionRefs
	}
	if len(parentSup) != len(childSupport) {
		return true, nil
	}
	for i := range parentSup {
		if parentSup[i] != childSupport[i] {
			return true, nil
		}
	}
	return false, nil
}

func expDirectDependencies(
	rx *store.ReadTx,
	obj expObject,
	extraRepos map[string]struct{},
	hasPurgedRepos bool,
) ([]expDepRef, error) {
	conn := rx.Conn()
	indexByRef := make(map[string]int)
	var out []expDepRef
	add := func(ref string, strict bool) {
		if ref == "" || ref == obj.ObjectID || ref == obj.RevisionID {
			return
		}
		if idx, ok := indexByRef[ref]; ok {
			if strict {
				out[idx].strict = true
			}
			return
		}
		indexByRef[ref] = len(out)
		out = append(out, expDepRef{ref: ref, strict: strict})
	}
	addPtr := func(ref *string, strict bool) {
		if ref != nil {
			add(*ref, strict)
		}
	}
	addAll := func(refs []string, strict bool) {
		for _, r := range refs {
			add(r, strict)
		}
	}
	addRepo := func(repoID string) {
		if repoID != "" {
			extraRepos[repoID] = struct{}{}
		}
	}
	addTask := func(taskID string) error {
		if taskID == "" {
			return nil
		}
		closures, err := store.ResolveTaskScopeClosures(rx.Context(), rx, []string{taskID})
		if err != nil {
			return expFailure{kind: expFailIO, msg: err.Error()}
		}
		cl := closures[taskID]
		for _, r := range cl.Repos {
			addRepo(r)
		}
		for _, wt := range cl.StrictUnresolvedWorktrees {
			add(wt, true)
		}
		if hasPurgedRepos {
			for _, wt := range cl.UnresolvedWorktrees {
				add(wt, true)
			}
		}
		if obj.Kind != "task" || taskID != obj.ObjectID {
			add(taskID, hasPurgedRepos && len(cl.Repos) == 0)
		}
		return nil
	}

	for _, srcID := range []string{obj.RevisionID, obj.ObjectID} {
		rels, err := rx.ListOutgoingRelations(srcID, "", expMaxDependencies+1)
		if err != nil {
			return nil, expFailure{kind: expFailIO, msg: err.Error()}
		}
		for _, rel := range rels {
			add(rel.TargetID, false)
		}
	}

	if obj.WorktreeID != nil && *obj.WorktreeID != "" {
		wtMap, err := store.ResolveWorktreeReposBatch(rx.Context(), rx, []string{*obj.WorktreeID})
		if err != nil {
			return nil, expFailure{kind: expFailIO, msg: err.Error()}
		}
		for _, wr := range wtMap[*obj.WorktreeID] {
			addRepo(wr)
		}
		if obj.Kind != "worktree" {
			add(*obj.WorktreeID, true)
		}
	}
	if obj.WorkstreamID != nil && *obj.WorkstreamID != "" && obj.Kind != "workstream" {
		wsRepos, err := opsQueryStrings(conn,
			`SELECT DISTINCT repository_id FROM work_episodes WHERE episode_id = ? AND boundary_status = 'workstream' AND repository_id IS NOT NULL`,
			*obj.WorkstreamID)
		if err != nil {
			return nil, expFailure{kind: expFailIO, msg: err.Error()}
		}
		for _, wr := range wsRepos {
			addRepo(wr)
		}
		add(*obj.WorkstreamID, true)
	}
	if obj.Kind == "task" {
		if err := addTask(obj.ObjectID); err != nil {
			return nil, err
		}
	} else if obj.TaskID != nil {
		if err := addTask(*obj.TaskID); err != nil {
			return nil, err
		}
	}

	if err := expCollectKindSQLDeps(conn, obj, add, addPtr, addRepo); err != nil {
		return nil, err
	}

	extracted, ok := opsExtractPayloadRefs(obj.Kind, "", obj.PayloadJSON, hasPurgedRepos)
	if ok {
		for _, sc := range extracted.scopes {
			for _, r := range sc.repos {
				addRepo(r)
			}
			for _, wt := range sc.worktrees {
				add(wt, true)
			}
			for _, t := range sc.tasks {
				if err := addTask(t); err != nil {
					return nil, err
				}
			}
		}
		for _, r := range extracted.refs {
			add(r.ref, r.strict)
		}
		for _, r := range extracted.exportOnlyRefs {
			add(r.ref, r.strict)
		}
	}

	switch obj.Kind {
	case "atom":
		if obj.RepositoryID == nil && len(extracted.childSupportRefs) == 0 {
			scRefs, err := expContractSupportRefs(conn, obj.RevisionID)
			if err != nil {
				return nil, err
			}
			addAll(scRefs, true)
		}
	case "procedure":
		if ok {
			if extracted.parentRevID != "" {
				repaired, err := expIsProcedureSupportRepair(conn, obj, extracted.parentRevID, extracted.childSupportRefs)
				if err != nil {
					return nil, err
				}
				if !repaired {
					add(extracted.parentRevID, true)
				}
			}
			if obj.RepositoryID == nil && len(extracted.childSupportRefs) == 0 {
				scRefs, err := expContractSupportRefs(conn, obj.RevisionID)
				if err != nil {
					return nil, err
				}
				addAll(scRefs, true)
			}
		}
	}

	return out, nil
}

func expCollectKindSQLDeps(
	conn *sqlite3.Conn,
	obj expObject,
	add func(string, bool),
	addPtr func(*string, bool),
	addRepo func(string),
) error {
	switch obj.Kind {
	case "proposal":
		type propCols struct {
			targetID *string
			baseRev  *string
		}
		if cols, err := sqlite.QueryOne(conn,
			`SELECT target_id, base_revision_id FROM proposals WHERE proposal_revision_id = ?`,
			func(stmt *sqlite3.Stmt) (propCols, error) {
				return propCols{targetID: sqlite.ScanNullText(stmt, 0), baseRev: sqlite.ScanNullText(stmt, 1)}, nil
			}, obj.RevisionID); err == nil {
			addPtr(cols.targetID, true)
			addPtr(cols.baseRev, true)
		} else if !errors.Is(err, sqlite.ErrNotFound) {
			return expFailure{kind: expFailIO, msg: err.Error()}
		}

	case "core_membership":
		type cmCols struct {
			atomRev string
			scRef   string
		}
		if cols, err := sqlite.QueryOne(conn,
			`SELECT atom_revision_id, support_contract_ref FROM core_memberships WHERE membership_revision_id = ?`,
			func(stmt *sqlite3.Stmt) (cmCols, error) {
				return cmCols{atomRev: stmt.ColumnText(0), scRef: stmt.ColumnText(1)}, nil
			}, obj.RevisionID); err == nil {
			add(cols.atomRev, true)
			add(cols.scRef, true)
		} else if !errors.Is(err, sqlite.ErrNotFound) {
			return expFailure{kind: expFailIO, msg: err.Error()}
		}

	case "semantic_digest":
		type digCols struct {
			epID      *string
			srcInstID *string
		}
		if cols, err := sqlite.QueryOne(conn,
			`SELECT episode_id, source_instance_id FROM semantic_digests WHERE semantic_digest_id = ?`,
			func(stmt *sqlite3.Stmt) (digCols, error) {
				return digCols{epID: sqlite.ScanNullText(stmt, 0), srcInstID: sqlite.ScanNullText(stmt, 1)}, nil
			}, obj.ObjectID); err == nil {
			addPtr(cols.epID, true)
			if obj.RepositoryID == nil && cols.srcInstID != nil && *cols.srcInstID != "" {
				sessRepos, qErr := opsQueryStrings(conn, `
					SELECT DISTINCT resolved_repository_id FROM sessions
					WHERE source_instance_id = ? AND resolved_repository_id IS NOT NULL
					UNION
					SELECT DISTINCT prospective_repository_id FROM sessions
					WHERE source_instance_id = ? AND prospective_repository_id IS NOT NULL
				`, *cols.srcInstID, *cols.srcInstID)
				if qErr != nil {
					return expFailure{kind: expFailIO, msg: qErr.Error()}
				}
				for _, sr := range sessRepos {
					addRepo(sr)
				}
			}
		} else if !errors.Is(err, sqlite.ErrNotFound) {
			return expFailure{kind: expFailIO, msg: err.Error()}
		}

	case "work_binding":
		if epID, err := sqlite.QueryOne(conn,
			`SELECT episode_id FROM work_bindings WHERE revision_id = ?`,
			func(stmt *sqlite3.Stmt) (*string, error) {
				return sqlite.ScanNullText(stmt, 0), nil
			}, obj.RevisionID); err == nil {
			addPtr(epID, false)
		} else if !errors.Is(err, sqlite.ErrNotFound) {
			return expFailure{kind: expFailIO, msg: err.Error()}
		}

	case "source_observation", "source_receipt":
		if obj.SourceRec != nil && obj.RepositoryID == nil {
			sessRepos, err := opsQueryStrings(conn, `
				SELECT DISTINCT resolved_repository_id FROM sessions
				WHERE (source_instance_id = ? OR session_id = ?) AND resolved_repository_id IS NOT NULL
				UNION
				SELECT DISTINCT prospective_repository_id FROM sessions
				WHERE (source_instance_id = ? OR session_id = ?) AND prospective_repository_id IS NOT NULL
			`, obj.SourceRec.SourceInstanceID, obj.SourceRec.SourceSessionRef,
				obj.SourceRec.SourceInstanceID, obj.SourceRec.SourceSessionRef)
			if err != nil {
				return expFailure{kind: expFailIO, msg: err.Error()}
			}
			for _, sr := range sessRepos {
				addRepo(sr)
			}
		}
	}
	return nil
}

func expLookupCurrentObject(rx *store.ReadTx, ref string) (expObject, error) {
	return expLookupObject(rx, ref, true)
}

func expLookupAnyObjectOptional(rx *store.ReadTx, ref string) (expObject, bool, error) {
	return expLookupObjectOptional(rx, ref, false)
}

type expTableSpec struct {
	kind           string
	query          string
	argCount       int
	hasIsCurrent   bool
	checkAmbiguous bool
	miscGroup      bool
	depOnly        bool
}

var expTableSpecs = []expTableSpec{
	{
		kind: "atom",
		query: `SELECT atom_id, revision_id, is_current, repository_id, worktree_id, task_id,
		               lifecycle_status, NULL, support_state, updated_seq, payload_json, NULL
		        FROM atoms WHERE (atom_id = ? AND is_current = 1) OR revision_id = ? LIMIT 2`,
		hasIsCurrent:   true,
		checkAmbiguous: true,
	},
	{
		kind: "procedure",
		query: `SELECT procedure_id, revision_id, is_current, repository_id, worktree_id, NULL,
		               NULL, publication_state, support_state, updated_seq, payload_json, NULL
		        FROM procedures WHERE (procedure_id = ? AND is_current = 1) OR revision_id = ? LIMIT 2`,
		hasIsCurrent:   true,
		checkAmbiguous: true,
	},
	{
		kind: "proposal",
		query: `SELECT proposal_id, proposal_revision_id, is_current, repository_id, worktree_id, task_id,
		               status, NULL, NULL, updated_seq, payload_json, NULL
		        FROM proposals WHERE (proposal_id = ? AND is_current = 1) OR proposal_revision_id = ? LIMIT 2`,
		hasIsCurrent:   true,
		checkAmbiguous: true,
	},
	{
		kind: "core_membership",
		query: `SELECT core_membership_id, membership_revision_id, is_current, repository_id, NULL, NULL,
		               CASE WHEN active != 0 THEN 'active' ELSE 'inactive' END, NULL, NULL, updated_seq, payload_json, NULL
		        FROM core_memberships WHERE (core_membership_id = ? AND is_current = 1) OR membership_revision_id = ? LIMIT 2`,
		hasIsCurrent: true,
	},
	{
		kind: "semantic_digest",
		query: `SELECT semantic_digest_id, semantic_digest_id, 1, repository_id, worktree_id, task_id,
		               status, NULL, NULL, updated_seq, payload_json, NULL
		        FROM semantic_digests WHERE semantic_digest_id = ?`,
		argCount: 1,
	},
	{
		kind: "task",
		query: `SELECT task_id, revision_id, is_current, NULL, NULL, NULL,
		               lifecycle, NULL, NULL, updated_seq, payload_json, NULL
		        FROM tasks WHERE (task_id = ? AND is_current = 1) OR revision_id = ? LIMIT 2`,
		hasIsCurrent: true,
	},
	{
		kind: "work_episode",
		query: `SELECT episode_id, revision_id, is_current, repository_id, worktree_id, task_id,
		               lifecycle_status, NULL, NULL, updated_seq, payload_json, workstream_id
		        FROM work_episodes WHERE boundary_status <> 'workstream' AND ((episode_id = ? AND is_current = 1) OR revision_id = ?) LIMIT 2`,
		hasIsCurrent: true,
	},
	{
		kind: "workstream",
		query: `SELECT workstream_id, revision_id, is_current, repository_id, worktree_id, task_id,
		               lifecycle_status, NULL, NULL, updated_seq, payload_json, NULL
		        FROM work_episodes WHERE boundary_status = 'workstream' AND ((episode_id = ? AND is_current = 1) OR revision_id = ?) LIMIT 2`,
		hasIsCurrent: true,
	},
	{
		kind: "repository",
		query: `SELECT repository_id, repository_id || '@' || repository_revision, 1, repository_id, NULL, NULL,
		               NULL, NULL, NULL, updated_seq, payload_json, NULL
		        FROM repositories WHERE repository_id = ?`,
		argCount:  1,
		miscGroup: true,
	},
	{
		kind: "worktree",
		query: `SELECT worktree_id, worktree_id || '@' || worktree_revision, 1, repository_id, worktree_id, NULL,
		               lifecycle, NULL, NULL, updated_seq, payload_json, NULL
		        FROM worktrees WHERE worktree_id = ? AND is_current = 1`,
		argCount:  1,
		miscGroup: true,
	},
	{
		kind: "support_contract",
		query: `SELECT support_contract_revision_id, support_contract_revision_id, 1, NULL, NULL, NULL,
		               NULL, NULL, validation_state, updated_seq, contract_json, NULL
		        FROM support_contracts WHERE support_contract_revision_id = ?`,
		argCount:  1,
		miscGroup: true,
		depOnly:   true,
	},
	{
		kind: "work_binding",
		query: `SELECT object_id, revision_id, is_current, repository_id, worktree_id, primary_task_id,
		               resolution_state, NULL, NULL, updated_seq, payload_json, primary_workstream_id
		        FROM work_bindings WHERE (object_id = ? AND is_current = 1) OR revision_id = ? OR record_id = ? LIMIT 1`,
		argCount:     3,
		hasIsCurrent: true,
		miscGroup:    true,
		depOnly:      true,
	},
}

func expLookupObject(rx *store.ReadTx, ref string, requireCurrent bool) (expObject, error) {
	obj, found, err := expLookupObjectOptional(rx, ref, requireCurrent)
	if err != nil {
		return expObject{}, err
	}
	if !found {
		return expObject{}, expFailure{kind: expFailConflict, msg: "object reference missing, stale, or ambiguous"}
	}
	return obj, nil
}

func expLookupObjectOptional(rx *store.ReadTx, ref string, requireCurrent bool) (expObject, bool, error) {
	var matches []expObject
	miscMatched := false
	conn := rx.Conn()

	for _, spec := range expTableSpecs {
		if requireCurrent && spec.depOnly {
			continue
		}
		if spec.miscGroup && miscMatched {
			continue
		}
		obj, ok, err := expQueryTableSpec(conn, spec, ref, requireCurrent)
		if err != nil {
			return expObject{}, false, err
		}
		if ok {
			matches = append(matches, obj)
			if spec.miscGroup {
				miscMatched = true
			}
		}
	}
	if obj, ok, err := expQuerySourceRecord(rx, ref); err != nil {
		return expObject{}, false, err
	} else if ok {
		matches = append(matches, obj)
	}

	if len(matches) == 0 {
		return expObject{}, false, nil
	}
	if len(matches) > 1 {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "object reference missing, stale, or ambiguous"}
	}
	return matches[0], true, nil
}

func expQueryTableSpec(conn *sqlite3.Conn, spec expTableSpec, ref string, requireCurrent bool) (expObject, bool, error) {
	stmt, _, err := conn.Prepare(spec.query)
	if err != nil {
		return expObject{}, false, expFailure{kind: expFailIO, msg: err.Error()}
	}
	defer stmt.Close()
	argCount := spec.argCount
	if argCount == 0 {
		argCount = 2
	}
	for i := 1; i <= argCount; i++ {
		stmt.BindText(i, ref)
	}
	if !stmt.Step() {
		return expObject{}, false, stmt.Err()
	}
	if spec.hasIsCurrent && requireCurrent && stmt.ColumnInt64(2) == 0 {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "selected " + spec.kind + " revision is not current"}
	}
	objID := stmt.ColumnText(0)
	obj := expObject{
		StableKey:    spec.kind + ":" + objID,
		Kind:         spec.kind,
		ObjectID:     objID,
		RevisionID:   stmt.ColumnText(1),
		RepositoryID: sqlite.ScanNullText(stmt, 3),
		WorktreeID:   sqlite.ScanNullText(stmt, 4),
		TaskID:       sqlite.ScanNullText(stmt, 5),
		Lifecycle:    sqlite.ScanNullText(stmt, 6),
		Publication:  sqlite.ScanNullText(stmt, 7),
		Support:      sqlite.ScanNullText(stmt, 8),
		UpdatedSeq:   stmt.ColumnInt64(9),
		PayloadJSON:  stmt.ColumnText(10),
		WorkstreamID: sqlite.ScanNullText(stmt, 11),
	}
	if spec.checkAmbiguous && stmt.Step() {
		return expObject{}, false, expFailure{kind: expFailConflict, msg: "ambiguous " + spec.kind + " ref"}
	}
	return obj, true, stmt.Err()
}

func expQuerySourceRecord(rx *store.ReadTx, ref string) (expObject, bool, error) {
	rec, err := rx.GetSourceRecordByRef(ref, ref)
	if errors.Is(err, store.ErrNotFound) {
		return expObject{}, false, nil
	}
	if err != nil {
		return expObject{}, false, expFailure{kind: expFailIO, msg: err.Error()}
	}
	kind := "source_observation"
	objID := rec.SourceObservationID
	payload := rec.ObservationJSON
	if ref == rec.SourceReceiptID {
		kind = "source_receipt"
		objID = rec.SourceReceiptID
		payload = rec.ReceiptJSON
	}
	return expObject{
		StableKey:    kind + ":" + objID,
		Kind:         kind,
		ObjectID:     objID,
		RevisionID:   objID,
		RepositoryID: rec.RepositoryID,
		WorktreeID:   rec.WorktreeID,
		TaskID:       rec.TaskID,
		UpdatedSeq:   rec.UpdatedSeq,
		PayloadJSON:  payload,
		SourceRec:    rec,
	}, true, nil
}

func expSnapshotsEqual(a, b *expSnapshot) bool {
	if len(a.objects) != len(b.objects) ||
		len(a.dependencies) != len(b.dependencies) ||
		len(a.extraRepos) != len(b.extraRepos) {
		return false
	}
	for i := range a.objects {
		if !expObjectsEqual(a.objects[i], b.objects[i]) {
			return false
		}
	}
	for k, listA := range a.dependencies {
		listB, ok := b.dependencies[k]
		if !ok || len(listA) != len(listB) {
			return false
		}
		for i := range listA {
			if !expObjectsEqual(listA[i], listB[i]) {
				return false
			}
		}
	}
	for r := range a.extraRepos {
		if _, ok := b.extraRepos[r]; !ok {
			return false
		}
	}
	return true
}

func expObjectsEqual(a, b expObject) bool {
	return a.StableKey == b.StableKey &&
		a.Kind == b.Kind &&
		a.ObjectID == b.ObjectID &&
		a.RevisionID == b.RevisionID &&
		a.UpdatedSeq == b.UpdatedSeq &&
		a.PayloadJSON == b.PayloadJSON
}
