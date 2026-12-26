package store

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/ncruces/go-sqlite3"
)

type InboxItem struct {
	RowID        string
	ItemKind     string
	ObjectID     string
	ScopeKind    string
	RepositoryID *string
	WorktreeID   *string
	TaskID       *string
	UpdatedSeq   int64
	OccurredAtUS int64
	IngestedAtUS int64
	PayloadJSON  string
}

func repoReadableCond(col string) string {
	return `(` + col + ` IS NULL OR (` +
		`NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = ` + col + `)` +
		` AND NOT EXISTS (` +
		`SELECT 1 FROM repositories r WHERE r.repository_id = ` + col +
		` AND (r.user_disabled = 1 OR r.trust_revoked = 1))` +
		`))`
}

func worktreeReadableCond(col string) string {
	return `(` + col + ` IS NULL OR (` +
		`NOT EXISTS (` +
		`SELECT 1 FROM worktrees w JOIN scope_purges sp ON sp.repository_id = w.repository_id` +
		` WHERE w.worktree_id = ` + col + ` AND w.is_current = 1)` +
		` AND NOT EXISTS (` +
		`SELECT 1 FROM worktrees w JOIN repositories r ON r.repository_id = w.repository_id` +
		` WHERE w.worktree_id = ` + col + ` AND w.is_current = 1` +
		` AND (r.user_disabled = 1 OR r.trust_revoked = 1))` +
		`))`
}

func repoBlockedCond(col string) string {
	return `(` + col + ` IS NOT NULL AND (` +
		`EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = ` + col + `)` +
		` OR EXISTS (SELECT 1 FROM repositories r WHERE r.repository_id = ` + col +
		` AND (r.user_disabled = 1 OR r.trust_revoked = 1))` +
		`))`
}

func worktreeBlockedCond(col string) string {
	return `(` + col + ` IS NOT NULL AND (` +
		`EXISTS (SELECT 1 FROM worktrees w JOIN scope_purges sp ON sp.repository_id = w.repository_id` +
		` WHERE w.worktree_id = ` + col + ` AND w.is_current = 1)` +
		` OR EXISTS (SELECT 1 FROM worktrees w JOIN repositories r ON r.repository_id = w.repository_id` +
		` WHERE w.worktree_id = ` + col + ` AND w.is_current = 1` +
		` AND (r.user_disabled = 1 OR r.trust_revoked = 1))` +
		`))`
}

func sourceInstanceReadableCond(col string) string {
	return `NOT EXISTS (` +
		`SELECT 1 FROM sessions s_chk` +
		` WHERE (s_chk.source_instance_id = ` + col + ` OR s_chk.source_key = ` + col + `)` +
		` AND (` + repoBlockedCond("s_chk.resolved_repository_id") +
		` OR ` + worktreeBlockedCond("s_chk.resolved_worktree_id") +
		` OR ` + repoBlockedCond("s_chk.prospective_repository_id") +
		` OR ` + worktreeBlockedCond("s_chk.prospective_worktree_id") + `)` +
		`) AND NOT EXISTS (` +
		`SELECT 1 FROM source_records sr_chk` +
		` WHERE sr_chk.source_instance_id = ` + col +
		` AND (` + repoBlockedCond("sr_chk.repository_id") +
		` OR ` + worktreeBlockedCond("sr_chk.worktree_id") + `)` +
		`)`
}

func sessionReadableCond(col string) string {
	return `NOT EXISTS (` +
		`SELECT 1 FROM sessions s_chk` +
		` WHERE s_chk.session_id = ` + col +
		` AND (` + repoBlockedCond("s_chk.resolved_repository_id") +
		` OR ` + worktreeBlockedCond("s_chk.resolved_worktree_id") +
		` OR ` + repoBlockedCond("s_chk.prospective_repository_id") +
		` OR ` + worktreeBlockedCond("s_chk.prospective_worktree_id") + `)` +
		`)`
}

func repoNotPurgedCond(col string) string {
	return `(` + col + ` IS NULL OR NOT EXISTS (` +
		`SELECT 1 FROM scope_purges sp WHERE sp.repository_id = ` + col + `))`
}

func worktreeNotPurgedCond(col string) string {
	return `(` + col + ` IS NULL OR NOT EXISTS (` +
		`SELECT 1 FROM worktrees w JOIN scope_purges sp ON sp.repository_id = w.repository_id` +
		` WHERE w.worktree_id = ` + col + ` AND w.is_current = 1))`
}

func (r *ReadTx) ResolveTaskScopeLinks(taskID string) (repos []string, worktrees []string, err error) {
	if r == nil || r.conn == nil || taskID == "" {
		return nil, nil, nil
	}
	closures, err := ResolveTaskScopeClosures(r.ctx, r, []string{taskID})
	if err != nil {
		return nil, nil, err
	}
	cl := closures[taskID]
	return cl.Repos, cl.Worktrees, nil
}

func (r *ReadTx) ResolveTaskControllingRepos(taskID string) ([]string, error) {
	repos, _, err := r.ResolveTaskScopeLinks(taskID)
	return repos, err
}

func (r *ReadTx) ListWorktreeLinkedTaskIDs(worktreeID string) ([]string, error) {
	if r == nil || r.conn == nil || worktreeID == "" {
		return nil, nil
	}
	taskSet := make(map[string]struct{})
	addTask := func(s string) {
		if s != "" {
			taskSet[s] = struct{}{}
		}
	}

	stmt, _, err := r.conn.Prepare(`
		SELECT task_id FROM workstreams WHERE worktree_id = ?
		UNION
		SELECT task_id FROM work_episodes WHERE worktree_id = ?
		UNION
		SELECT task_id FROM work_attempts WHERE worktree_id = ?
		UNION
		SELECT primary_task_id FROM work_bindings WHERE worktree_id = ? AND primary_task_id IS NOT NULL
	`)
	if err != nil {
		return nil, err
	}
	for i := 1; i <= 4; i++ {
		stmt.BindText(i, worktreeID)
	}
	for stmt.Step() {
		if tid := scanNullText(stmt, 0); tid != nil {
			addTask(*tid)
		}
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return nil, stepErr
	}

	tStmt, _, err := r.conn.Prepare(`SELECT task_id, payload_json FROM tasks WHERE is_current = 1`)
	if err != nil {
		return nil, err
	}
	for tStmt.Step() {
		tid := tStmt.ColumnText(0)
		var tp taskScopePayload
		if json.Unmarshal([]byte(tStmt.ColumnText(1)), &tp) != nil {
			continue
		}
		matched := false
		for _, w := range tp.topLevelWorktreeIDs() {
			if w == worktreeID {
				matched = true
				break
			}
		}
		for _, sm := range tp.ScopeMemberships {
			if matched {
				break
			}
			for _, w := range sm.worktreeIDs() {
				if w == worktreeID {
					matched = true
					break
				}
			}
		}
		if matched {
			addTask(tid)
		}
	}
	tErr := tStmt.Err()
	tStmt.Close()
	if tErr != nil {
		return nil, tErr
	}
	return sortedMapKeys(taskSet), nil
}

func ResolveTaskControllingRepos(r Reader, taskID string) ([]string, error) {
	if r == nil {
		return nil, nil
	}
	return r.readTx().ResolveTaskControllingRepos(taskID)
}

func (r *ReadTx) isRepoBlocked(repoID string) (bool, error) {
	return IsRepositoryBlocked(r, repoID)
}

func (r *ReadTx) isWorktreeBlocked(wtID string) (bool, error) {
	if r == nil || r.conn == nil || wtID == "" {
		return false, nil
	}
	byWt, err := ResolveWorktreeReposBatch(r.ctx, r, []string{wtID})
	if err != nil {
		return false, err
	}
	return AnyRepositoryBlocked(r, byWt[wtID])
}

func (r *ReadTx) IsTaskReadable(taskID string) (bool, error) {
	if r == nil || r.conn == nil || taskID == "" {
		return true, nil
	}
	repos, err := r.ResolveTaskControllingRepos(taskID)
	if err != nil {
		return false, err
	}
	for _, rid := range repos {
		blocked, err := r.isRepoBlocked(rid)
		if err != nil {
			return false, err
		}
		if blocked {
			return false, nil
		}
	}
	return true, nil
}

func IsTaskReadable(r Reader, taskID string) (bool, error) {
	if r == nil {
		return true, nil
	}
	return r.readTx().IsTaskReadable(taskID)
}

func (r *ReadTx) IsTaskPurged(taskID string) (bool, error) {
	if r == nil || r.conn == nil || taskID == "" {
		return false, nil
	}
	repos, err := r.ResolveTaskControllingRepos(taskID)
	if err != nil {
		return false, err
	}
	for _, rid := range repos {
		purged, err := r.IsRepositoryPurged(rid)
		if err != nil {
			return false, err
		}
		if purged {
			return true, nil
		}
	}
	return false, nil
}

func (r *ReadTx) isTaskReadableCached(taskID string, cache map[string]bool) (bool, error) {
	if taskID == "" {
		return true, nil
	}
	if ok, seen := cache[taskID]; seen {
		return ok, nil
	}
	ok, err := r.IsTaskReadable(taskID)
	if err != nil {
		return false, err
	}
	cache[taskID] = ok
	return ok, nil
}

func (r *ReadTx) isTaskPurgedCached(taskID string, cache map[string]bool) (bool, error) {
	if taskID == "" {
		return false, nil
	}
	if purged, seen := cache[taskID]; seen {
		return purged, nil
	}
	purged, err := r.IsTaskPurged(taskID)
	if err != nil {
		return false, err
	}
	cache[taskID] = purged
	return purged, nil
}

func (r *ReadTx) isScopeTupleReadable(repoID, wtID, taskID string, taskCache map[string]bool) (bool, error) {
	if repoID != "" {
		blocked, err := r.isRepoBlocked(repoID)
		if err != nil || blocked {
			return !blocked, err
		}
	}
	if wtID != "" {
		blocked, err := r.isWorktreeBlocked(wtID)
		if err != nil || blocked {
			return !blocked, err
		}
	}
	if taskID != "" {
		return r.isTaskReadableCached(taskID, taskCache)
	}
	return true, nil
}

func (r *ReadTx) isWorkEpisodeRefReadable(epRef string, taskCache map[string]bool) (bool, error) {
	if epRef == "" {
		return true, nil
	}
	stmt, _, err := r.conn.Prepare(`
		SELECT COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM work_episodes
		WHERE revision_id = ? OR (episode_id = ? AND is_current = 1)
		LIMIT 1
	`)
	if err != nil {
		return false, err
	}
	stmt.BindText(1, epRef)
	stmt.BindText(2, epRef)
	var repoID, wtID, taskID string
	found := stmt.Step()
	if found {
		repoID = stmt.ColumnText(0)
		wtID = stmt.ColumnText(1)
		taskID = stmt.ColumnText(2)
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil || !found {
		return true, stepErr
	}
	return r.isScopeTupleReadable(repoID, wtID, taskID, taskCache)
}

func (r *ReadTx) isBaseRevisionReadable(targetKind, baseRevID string, taskCache map[string]bool) (bool, error) {
	if baseRevID == "" {
		return true, nil
	}
	var q string
	switch targetKind {
	case "atom":
		q = `SELECT COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, '') FROM atoms WHERE revision_id = ? LIMIT 1`
	case "procedure":
		q = `SELECT COALESCE(repository_id, ''), COALESCE(worktree_id, ''), '' FROM procedures WHERE revision_id = ? LIMIT 1`
	case "core_membership":
		q = `SELECT COALESCE(repository_id, ''), '', '' FROM core_memberships WHERE membership_revision_id = ? LIMIT 1`
	default:
		return true, nil
	}
	stmt, _, err := r.conn.Prepare(q)
	if err != nil {
		return false, err
	}
	stmt.BindText(1, baseRevID)
	var repoID, wtID, taskID string
	found := stmt.Step()
	if found {
		repoID = stmt.ColumnText(0)
		wtID = stmt.ColumnText(1)
		taskID = stmt.ColumnText(2)
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil || !found {
		return true, stepErr
	}
	return r.isScopeTupleReadable(repoID, wtID, taskID, taskCache)
}

type scopeFieldsJSON struct {
	RepositoryID string `json:"repository_id"`
	WorktreeID   string `json:"worktree_id"`
	TaskID       string `json:"task_id"`
}

func (r *ReadTx) isMemoryPayloadReadable(
	kind string, taskID, auxID *string, payloadJSON string, taskCache map[string]bool,
) (bool, error) {
	if taskID != nil && *taskID != "" {
		ok, err := r.isTaskReadableCached(*taskID, taskCache)
		if err != nil || !ok {
			return ok, err
		}
	}
	switch kind {
	case "atom":
		var ap struct {
			Scope scopeFieldsJSON `json:"scope"`
		}
		if json.Unmarshal([]byte(payloadJSON), &ap) == nil {
			return r.isScopeTupleReadable(ap.Scope.RepositoryID, ap.Scope.WorktreeID, ap.Scope.TaskID, taskCache)
		}
	case "procedure":
		var pp struct {
			Draft struct {
				Scope scopeFieldsJSON `json:"scope"`
			} `json:"draft"`
		}
		if json.Unmarshal([]byte(payloadJSON), &pp) == nil {
			return r.isScopeTupleReadable(
				pp.Draft.Scope.RepositoryID, pp.Draft.Scope.WorktreeID, pp.Draft.Scope.TaskID, taskCache,
			)
		}
	case "semantic_digest":
		if auxID != nil && *auxID != "" {
			ok, err := r.isWorkEpisodeRefReadable(*auxID, taskCache)
			if err != nil || !ok {
				return ok, err
			}
		}
		var dp struct {
			EpisodeID         *string `json:"episode_id"`
			EpisodeRevisionID *string `json:"episode_revision_id"`
		}
		if json.Unmarshal([]byte(payloadJSON), &dp) == nil {
			if dp.EpisodeRevisionID != nil && *dp.EpisodeRevisionID != "" {
				ok, err := r.isWorkEpisodeRefReadable(*dp.EpisodeRevisionID, taskCache)
				if err != nil || !ok {
					return ok, err
				}
			} else if dp.EpisodeID != nil && *dp.EpisodeID != "" && (auxID == nil || *dp.EpisodeID != *auxID) {
				ok, err := r.isWorkEpisodeRefReadable(*dp.EpisodeID, taskCache)
				if err != nil || !ok {
					return ok, err
				}
			}
		}
	case "proposal":
		var prp struct {
			TargetKind     string  `json:"target_kind"`
			BaseRevisionID *string `json:"base_revision_id"`
			Payload        struct {
				Kind string `json:"kind"`
				Atom *struct {
					Draft *struct {
						Scope scopeFieldsJSON `json:"scope"`
					} `json:"draft"`
				} `json:"atom"`
				Procedure *struct {
					Draft *struct {
						Scope scopeFieldsJSON `json:"scope"`
					} `json:"draft"`
				} `json:"procedure"`
				CoreMembership *struct {
					ScopeIdentity struct {
						RepositoryID string `json:"repository_id"`
					} `json:"scope_identity"`
				} `json:"core_membership"`
			} `json:"payload"`
		}
		if json.Unmarshal([]byte(payloadJSON), &prp) == nil {
			if prp.Payload.Atom != nil && prp.Payload.Atom.Draft != nil {
				sc := prp.Payload.Atom.Draft.Scope
				ok, err := r.isScopeTupleReadable(sc.RepositoryID, sc.WorktreeID, sc.TaskID, taskCache)
				if err != nil || !ok {
					return ok, err
				}
			}
			if prp.Payload.Procedure != nil && prp.Payload.Procedure.Draft != nil {
				sc := prp.Payload.Procedure.Draft.Scope
				ok, err := r.isScopeTupleReadable(sc.RepositoryID, sc.WorktreeID, sc.TaskID, taskCache)
				if err != nil || !ok {
					return ok, err
				}
			}
			if prp.Payload.CoreMembership != nil {
				ok, err := r.isScopeTupleReadable(
					prp.Payload.CoreMembership.ScopeIdentity.RepositoryID, "", "", taskCache,
				)
				if err != nil || !ok {
					return ok, err
				}
			}
			baseRev := ""
			if auxID != nil && *auxID != "" {
				baseRev = *auxID
			} else if prp.BaseRevisionID != nil {
				baseRev = *prp.BaseRevisionID
			}
			if baseRev != "" {
				return r.isBaseRevisionReadable(prp.TargetKind, baseRev, taskCache)
			}
		}
	}
	return true, nil
}

func sliceAfterCursor[T any](
	all []T,
	hasCursor bool,
	match func(T) bool,
	limit int,
	notFoundMsg string,
) ([]T, bool, error) {
	start := 0
	if hasCursor {
		found := false
		for i, item := range all {
			if match(item) {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return nil, false, fmt.Errorf("%w: %s", ErrInvalidInput, notFoundMsg)
		}
	}
	rem := all[start:]
	hasMore := len(rem) > limit
	if hasMore {
		rem = rem[:limit]
	}
	return rem, hasMore, nil
}

// ListInbox is purge-only: it excludes scope_purges while retaining user_disabled and trust_revoked repositories for review.
func (r *ReadTx) ListInbox(afterRowID string, limit int) ([]InboxItem, bool, error) {
	if limit <= 0 {
		limit = 64
	}
	all, err := r.collectInboxItems(false)
	if err != nil {
		return nil, false, err
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].UpdatedSeq != all[j].UpdatedSeq {
			return all[i].UpdatedSeq > all[j].UpdatedSeq
		}
		return all[i].RowID > all[j].RowID
	})
	return sliceAfterCursor(all, afterRowID != "",
		func(it InboxItem) bool { return it.RowID == afterRowID },
		limit, fmt.Sprintf("inbox cursor %q not found", afterRowID))
}

func (r *ReadTx) collectInboxItems(readableOnly bool) ([]InboxItem, error) {
	repoCond := repoNotPurgedCond
	wtCond := worktreeNotPurgedCond
	if readableOnly {
		repoCond = repoReadableCond
		wtCond = worktreeReadableCond
	}
	q := `
		SELECT row_id, item_kind, object_id, scope_kind, repository_id, worktree_id, task_id,
		       updated_seq, occurred_at_us, ingested_at_us, payload_json FROM (
			SELECT 'proposal:' || p.proposal_revision_id AS row_id, 'proposal' AS item_kind,
			       p.proposal_id AS object_id,
			       COALESCE(NULLIF(p.scope_kind, ''),
			         CASE
			           WHEN p.task_id IS NOT NULL THEN 'task'
			           WHEN p.worktree_id IS NOT NULL THEN 'worktree'
			           WHEN p.repository_id IS NOT NULL THEN 'repository'
			           ELSE 'global'
			         END) AS scope_kind,
			       p.repository_id, p.worktree_id, p.task_id,
			       p.updated_seq, p.occurred_at_us, p.ingested_at_us, p.payload_json
			FROM proposals p
			WHERE p.is_current = 1
			  AND p.status IN ('pending', 'deferred')
			  AND ` + repoCond("p.repository_id") + `
			  AND ` + wtCond("p.worktree_id") + `
			  AND (p.target_id IS NULL OR NOT EXISTS (
			    SELECT 1 FROM object_deletions od WHERE od.target_kind = p.target_kind AND od.target_id = p.target_id
			  ))

			UNION ALL
			SELECT 'procedure_negative:' || pn.negative_evidence_id AS row_id, 'procedure_negative' AS item_kind,
			       pn.negative_evidence_id AS object_id,
			       CASE
			         WHEN pn.task_id <> '' THEN 'task'
			         WHEN pn.worktree_id IS NOT NULL THEN 'worktree'
			         WHEN pn.repository_id IS NOT NULL THEN 'repository'
			         ELSE 'unassigned'
			       END AS scope_kind,
			       pn.repository_id, pn.worktree_id, NULLIF(pn.task_id, '') AS task_id,
			       pn.updated_seq, 0 AS occurred_at_us, 0 AS ingested_at_us, pn.payload_json
			FROM procedure_negative_evidence pn
			WHERE pn.review_status = 'pending'
			  AND ` + repoCond("pn.repository_id") + `
			  AND ` + wtCond("pn.worktree_id") + `

			UNION ALL
			SELECT 'worktree_transition:' || wt.worktree_transition_id || ':' || wt.transition_revision AS row_id,
			       'worktree_transition' AS item_kind, wt.worktree_transition_id AS object_id,
			       'worktree' AS scope_kind,
			       COALESCE(wt_to.repository_id, wt_from.repository_id) AS repository_id,
			       wt.to_worktree_id AS worktree_id, NULL AS task_id,
			       wt.updated_seq, 0 AS occurred_at_us, 0 AS ingested_at_us, wt.payload_json
			FROM worktree_transitions wt
			LEFT JOIN worktrees wt_to ON wt_to.worktree_id = wt.to_worktree_id AND wt_to.is_current = 1
			LEFT JOIN worktrees wt_from ON wt_from.worktree_id = wt.from_worktree_id AND wt_from.is_current = 1
			WHERE wt.is_current = 1 AND wt.actionable = 1
			  AND ` + repoCond("COALESCE(wt_to.repository_id, wt_from.repository_id)") + `

			UNION ALL
			SELECT 'work_episode:' || ep.revision_id AS row_id, 'work_episode' AS item_kind,
			       ep.episode_id AS object_id,
			       CASE
			         WHEN ep.task_id <> '' THEN 'task'
			         WHEN ep.worktree_id IS NOT NULL THEN 'worktree'
			         WHEN ep.repository_id IS NOT NULL THEN 'repository'
			         ELSE 'unassigned'
			       END AS scope_kind,
			       ep.repository_id, ep.worktree_id, NULLIF(ep.task_id, '') AS task_id,
			       ep.updated_seq, ep.occurred_at_us, ep.ingested_at_us, ep.payload_json
			FROM work_episodes ep
			WHERE ep.is_current = 1 AND ep.actionable = 1
			  AND ` + repoCond("ep.repository_id") + `
			  AND ` + wtCond("ep.worktree_id") + `

			UNION ALL
			SELECT 'work_attempt:' || wa.revision_id AS row_id, 'work_attempt' AS item_kind,
			       wa.attempt_id AS object_id,
			       CASE
			         WHEN wa.task_id <> '' THEN 'task'
			         WHEN wa.worktree_id IS NOT NULL THEN 'worktree'
			         WHEN wa.repository_id IS NOT NULL THEN 'repository'
			         ELSE 'unassigned'
			       END AS scope_kind,
			       wa.repository_id, wa.worktree_id, NULLIF(wa.task_id, '') AS task_id,
			       wa.updated_seq, 0 AS occurred_at_us, 0 AS ingested_at_us, wa.payload_json
			FROM work_attempts wa
			WHERE wa.is_current = 1 AND wa.actionable = 1
			  AND NOT EXISTS (
			    SELECT 1 FROM work_attempts wa2
			    WHERE wa2.is_current = 1 AND wa2.resumes_from_attempt_id = wa.attempt_id
			  )
			  AND ` + repoCond("wa.repository_id") + `
			  AND ` + wtCond("wa.worktree_id") + `

			UNION ALL
			SELECT 'support_contract:' || sc.support_contract_revision_id AS row_id, 'support_contract' AS item_kind,
			       sc.support_contract_revision_id AS object_id, 'unassigned' AS scope_kind,
			       NULL AS repository_id, NULL AS worktree_id, NULL AS task_id,
			       sc.updated_seq, 0 AS occurred_at_us, 0 AS ingested_at_us, sc.contract_json AS payload_json
			FROM support_contracts sc
			WHERE sc.validation_state IN ('revalidation_pending', 'insufficient', 'invalidated')

			UNION ALL
			SELECT 'capture_lane:' || cl.execution_lane_id AS row_id, 'capture_lane' AS item_kind,
			       cl.execution_lane_id AS object_id, 'unassigned' AS scope_kind,
			       NULL AS repository_id, NULL AS worktree_id, NULL AS task_id,
			       cl.updated_seq, 0 AS occurred_at_us, 0 AS ingested_at_us, cl.lane_json AS payload_json
			FROM capture_lanes cl
			WHERE cl.actionable = 1 OR cl.receipt_actionable = 1
		)
	`
	stmt, _, err := r.conn.Prepare(q)
	if err != nil {
		return nil, err
	}
	raw := make([]InboxItem, 0)
	for stmt.Step() {
		raw = append(raw, InboxItem{
			RowID:        stmt.ColumnText(0),
			ItemKind:     stmt.ColumnText(1),
			ObjectID:     stmt.ColumnText(2),
			ScopeKind:    stmt.ColumnText(3),
			RepositoryID: scanNullText(stmt, 4),
			WorktreeID:   scanNullText(stmt, 5),
			TaskID:       scanNullText(stmt, 6),
			UpdatedSeq:   stmt.ColumnInt64(7),
			OccurredAtUS: stmt.ColumnInt64(8),
			IngestedAtUS: stmt.ColumnInt64(9),
			PayloadJSON:  stmt.ColumnText(10),
		})
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return nil, stepErr
	}
	taskCache := make(map[string]bool)
	out := make([]InboxItem, 0, len(raw))
	for _, it := range raw {
		if readableOnly {
			if it.ItemKind == "proposal" {
				ok, err := r.isMemoryPayloadReadable("proposal", it.TaskID, nil, it.PayloadJSON, taskCache)
				if err != nil {
					return nil, err
				}
				if !ok {
					continue
				}
			} else if it.TaskID != nil && *it.TaskID != "" {
				ok, err := r.isTaskReadableCached(*it.TaskID, taskCache)
				if err != nil {
					return nil, err
				}
				if !ok {
					continue
				}
			}
		} else if it.TaskID != nil && *it.TaskID != "" {
			purged, err := r.isTaskPurgedCached(*it.TaskID, taskCache)
			if err != nil {
				return nil, err
			}
			if purged {
				continue
			}
		}
		out = append(out, it)
	}
	return out, nil
}

type ScopeDirectoryItem struct {
	CursorKey    string
	KindTier     int
	Kind         string
	ID           string
	RepositoryID *string
	UpdatedSeq   int64
	HasChildren  bool
	PayloadJSON  string
}

func (r *ReadTx) ListScopes(afterCursor string, limit int) ([]ScopeDirectoryItem, bool, error) {
	if limit <= 0 || limit > 64 {
		limit = 64
	}
	q := `
		SELECT kind_tier, kind, id, repository_id, updated_seq, has_children, payload_json FROM (
			SELECT 0 AS kind_tier, 'repository' AS kind, r.repository_id AS id, r.repository_id AS repository_id,
			       r.updated_seq,
			       EXISTS (SELECT 1 FROM worktrees w WHERE w.repository_id = r.repository_id AND w.is_current = 1) AS has_children,
			       r.payload_json
			FROM repositories r
			WHERE NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = r.repository_id)

			UNION ALL
			SELECT 1 AS kind_tier, 'task' AS kind, t.task_id AS id, NULL AS repository_id,
			       t.updated_seq,
			       EXISTS (SELECT 1 FROM workstreams ws WHERE ws.task_id = t.task_id AND ws.is_current = 1) AS has_children,
			       t.payload_json
			FROM tasks t
			WHERE t.is_current = 1
			  AND NOT EXISTS (
			    SELECT 1 FROM object_deletions od WHERE od.target_kind = 'task' AND od.target_id = t.task_id
			  )

			UNION ALL
			SELECT 2 AS kind_tier, 'worktree' AS kind, w.worktree_id AS id, w.repository_id AS repository_id,
			       w.updated_seq,
			       0 AS has_children,
			       w.payload_json
			FROM worktrees w
			WHERE w.is_current = 1
			  AND NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = w.repository_id)
		)
		ORDER BY kind_tier ASC, updated_seq DESC, id DESC
	`
	stmt, _, err := r.conn.Prepare(q)
	if err != nil {
		return nil, false, err
	}
	raw := make([]ScopeDirectoryItem, 0)
	for stmt.Step() {
		kind := stmt.ColumnText(1)
		id := stmt.ColumnText(2)
		raw = append(raw, ScopeDirectoryItem{
			CursorKey:    "object:work:" + kind + ":" + id,
			KindTier:     int(stmt.ColumnInt64(0)),
			Kind:         kind,
			ID:           id,
			RepositoryID: scanNullText(stmt, 3),
			UpdatedSeq:   stmt.ColumnInt64(4),
			HasChildren:  scanBool(stmt, 5),
			PayloadJSON:  stmt.ColumnText(6),
		})
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return nil, false, stepErr
	}

	taskPurgedCache := make(map[string]bool)
	all := make([]ScopeDirectoryItem, 0, len(raw))
	for _, item := range raw {
		if item.Kind == "task" {
			purged, err := r.isTaskPurgedCached(item.ID, taskPurgedCache)
			if err != nil {
				return nil, false, err
			}
			if purged {
				continue
			}
		}
		all = append(all, item)
	}

	return sliceAfterCursor(all, afterCursor != "",
		func(it ScopeDirectoryItem) bool { return it.CursorKey == afterCursor },
		limit, fmt.Sprintf("scope cursor %q not found", afterCursor))
}

type MemoryBrowseOrder string

const (
	MemoryOrderRecordedNewest MemoryBrowseOrder = "recorded_newest"
	MemoryOrderRecordedOldest MemoryBrowseOrder = "recorded_oldest"
	MemoryOrderEventNewest    MemoryBrowseOrder = "event_newest"
	MemoryOrderEventOldest    MemoryBrowseOrder = "event_oldest"
)

type MemoryBrowseFilter string

const (
	MemoryFilterAll        MemoryBrowseFilter = "all" // atoms, procedures, and core_memberships only (excludes digests and proposals)
	MemoryFilterAtoms      MemoryBrowseFilter = "atoms"
	MemoryFilterProcedures MemoryBrowseFilter = "procedures"
	MemoryFilterCore       MemoryBrowseFilter = "core"
	MemoryFilterSummaries  MemoryBrowseFilter = "summaries"
	MemoryFilterReferences MemoryBrowseFilter = "references"
)

type MemoryBrowseCursor struct {
	EventTimeUS    int64
	SourceEventSeq int64
	RowID          string
}

type MemoryBrowseQuery struct {
	Order         MemoryBrowseOrder
	Filter        MemoryBrowseFilter
	RepositoryID  string
	WorktreeID    string
	TaskID        string
	IncludeGlobal bool
	TimeBasis     string
	FromTimeUS    *int64
	UntilTimeUS   *int64
	After         *MemoryBrowseCursor
	Limit         int
}

type MemoryBrowseItem struct {
	RowID        string
	Kind         string
	ObjectID     string
	RevisionID   string
	ScopeKind    string
	RepositoryID *string
	WorktreeID   *string
	TaskID       *string
	OccurredAtUS int64
	IngestedAtUS int64
	UpdatedSeq   int64
	PayloadJSON  string
}

func (r *ReadTx) ListMemories(q MemoryBrowseQuery) ([]MemoryBrowseItem, bool, error) {
	if q.Order == "" {
		q.Order = MemoryOrderRecordedNewest
	}
	if q.Filter == "" {
		q.Filter = MemoryFilterAll
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 50
	}

	var parts []string
	include := func(k string) bool {
		switch q.Filter {
		case MemoryFilterAll:
			return k == "atom" || k == "procedure" || k == "core_membership"
		case MemoryFilterAtoms:
			return k == "atom"
		case MemoryFilterProcedures:
			return k == "procedure"
		case MemoryFilterCore:
			return k == "core_membership"
		case MemoryFilterSummaries:
			return k == "semantic_digest"
		case MemoryFilterReferences:
			return k == "proposal"
		default:
			return false
		}
	}

	if include("atom") {
		parts = append(parts, `
			SELECT 'atom:' || a.revision_id AS row_id, 'atom' AS kind, a.atom_id AS object_id, a.revision_id,
			       a.scope_kind, a.repository_id, a.worktree_id, a.task_id, NULL AS aux_id,
			       a.occurred_at_us, a.ingested_at_us, a.updated_seq, a.payload_json
			FROM atoms a
			WHERE a.is_current = 1
			  AND `+repoReadableCond("a.repository_id")+`
			  AND `+worktreeReadableCond("a.worktree_id")+`
			  AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'atom' AND od.target_id = a.atom_id)
		`)
	}
	if include("procedure") {
		parts = append(parts, `
			SELECT 'procedure:' || p.revision_id AS row_id, 'procedure' AS kind, p.procedure_id AS object_id, p.revision_id,
			       p.scope_kind, p.repository_id, p.worktree_id, NULL AS task_id, NULL AS aux_id,
			       p.occurred_at_us, p.ingested_at_us, p.updated_seq, p.payload_json
			FROM procedures p
			WHERE p.is_current = 1
			  AND `+repoReadableCond("p.repository_id")+`
			  AND `+worktreeReadableCond("p.worktree_id")+`
			  AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'procedure' AND od.target_id = p.procedure_id)
		`)
	}
	if include("core_membership") {
		parts = append(parts, `
			SELECT 'core_membership:' || c.membership_revision_id AS row_id, 'core_membership' AS kind,
			       c.core_membership_id AS object_id, c.membership_revision_id AS revision_id,
			       c.scope_kind, c.repository_id, NULL AS worktree_id, NULL AS task_id, NULL AS aux_id,
			       c.occurred_at_us, c.ingested_at_us, c.updated_seq, c.payload_json
			FROM core_memberships c
			WHERE c.is_current = 1
			  AND `+repoReadableCond("c.repository_id")+`
			  AND NOT EXISTS (
			    SELECT 1 FROM object_deletions od WHERE od.target_kind = 'core_membership' AND od.target_id = c.core_membership_id
			  )
		`)
	}
	if include("semantic_digest") {
		parts = append(parts, `
			SELECT 'semantic_digest:' || d.semantic_digest_id AS row_id, 'semantic_digest' AS kind,
			       d.semantic_digest_id AS object_id, d.semantic_digest_id AS revision_id,
			       CASE
			         WHEN d.task_id IS NOT NULL THEN 'task'
			         WHEN d.worktree_id IS NOT NULL THEN 'worktree'
			         WHEN d.repository_id IS NOT NULL THEN 'repository'
			         ELSE 'global'
			       END AS scope_kind,
			       d.repository_id, d.worktree_id, d.task_id, d.episode_id AS aux_id,
			       d.occurred_at_us, d.ingested_at_us, d.updated_seq, d.payload_json
			FROM semantic_digests d
			WHERE `+repoReadableCond("d.repository_id")+`
			  AND `+worktreeReadableCond("d.worktree_id")+`
		`)
	}
	if include("proposal") {
		parts = append(parts, `
			SELECT 'proposal:' || pr.proposal_revision_id AS row_id, 'proposal' AS kind,
			       pr.proposal_id AS object_id, pr.proposal_revision_id AS revision_id,
			       COALESCE(NULLIF(pr.scope_kind, ''),
			         CASE
			           WHEN pr.task_id IS NOT NULL THEN 'task'
			           WHEN pr.worktree_id IS NOT NULL THEN 'worktree'
			           WHEN pr.repository_id IS NOT NULL THEN 'repository'
			           ELSE 'global'
			         END) AS scope_kind,
			       pr.repository_id, pr.worktree_id, pr.task_id, pr.base_revision_id AS aux_id,
			       pr.occurred_at_us, pr.ingested_at_us, pr.updated_seq, pr.payload_json
			FROM proposals pr
			WHERE pr.is_current = 1
			  AND `+repoReadableCond("pr.repository_id")+`
			  AND `+worktreeReadableCond("pr.worktree_id")+`
		`)
	}
	if len(parts) == 0 {
		return nil, false, fmt.Errorf("%w: unknown memory browse filter %q", ErrInvalidInput, q.Filter)
	}

	var conds []string
	var args []any
	if q.RepositoryID != "" || q.WorktreeID != "" || q.TaskID != "" {
		var scopeParts []string
		if q.TaskID != "" {
			scopeParts = append(scopeParts, `m.task_id = ?`)
			args = append(args, q.TaskID)
		}
		if q.WorktreeID != "" {
			scopeParts = append(scopeParts, `m.worktree_id = ?`)
			args = append(args, q.WorktreeID)
		}
		if q.RepositoryID != "" {
			scopeParts = append(scopeParts, `m.repository_id = ?`)
			args = append(args, q.RepositoryID)
		}
		if q.IncludeGlobal {
			scopeParts = append(scopeParts, `m.scope_kind = 'global'`)
		}
		conds = append(conds, `(`+strings.Join(scopeParts, ` OR `)+`)`)
	}
	timeCol := `m.occurred_at_us`
	if q.TimeBasis == "recorded" {
		timeCol = `m.ingested_at_us`
	} else if q.TimeBasis != "" && q.TimeBasis != "event" {
		return nil, false, fmt.Errorf("%w: unknown memory browse time basis %q", ErrInvalidInput, q.TimeBasis)
	}
	if q.FromTimeUS != nil {
		conds = append(conds, timeCol+` >= ?`)
		args = append(args, *q.FromTimeUS)
	}
	if q.UntilTimeUS != nil {
		conds = append(conds, timeCol+` <= ?`)
		args = append(args, *q.UntilTimeUS)
	}

	baseSQL := `SELECT m.row_id, m.kind, m.object_id, m.revision_id, m.scope_kind,` +
		` m.repository_id, m.worktree_id, m.task_id, m.aux_id,` +
		` m.occurred_at_us, m.ingested_at_us, m.updated_seq, m.payload_json FROM (` +
		strings.Join(parts, ` UNION ALL `) + `) m`
	if len(conds) > 0 {
		baseSQL += ` WHERE ` + strings.Join(conds, ` AND `)
	}

	var orderSQL string
	switch q.Order {
	case MemoryOrderRecordedNewest:
		orderSQL = `ORDER BY m.updated_seq DESC, m.row_id ASC`
	case MemoryOrderRecordedOldest:
		orderSQL = `ORDER BY m.updated_seq ASC, m.row_id ASC`
	case MemoryOrderEventNewest:
		orderSQL = `ORDER BY m.occurred_at_us DESC, m.updated_seq DESC, m.row_id ASC`
	case MemoryOrderEventOldest:
		orderSQL = `ORDER BY m.occurred_at_us ASC, m.updated_seq ASC, m.row_id ASC`
	default:
		return nil, false, fmt.Errorf("%w: unknown memory browse order %q", ErrInvalidInput, q.Order)
	}

	stmt, _, err := r.conn.Prepare(baseSQL + ` ` + orderSQL)
	if err != nil {
		return nil, false, err
	}
	if err := bindAnyArgs(stmt, args); err != nil {
		stmt.Close()
		return nil, false, err
	}

	type rawBrowseRow struct {
		item  MemoryBrowseItem
		auxID *string
	}
	raw := make([]rawBrowseRow, 0)
	for stmt.Step() {
		raw = append(raw, rawBrowseRow{
			item: MemoryBrowseItem{
				RowID:        stmt.ColumnText(0),
				Kind:         stmt.ColumnText(1),
				ObjectID:     stmt.ColumnText(2),
				RevisionID:   stmt.ColumnText(3),
				ScopeKind:    stmt.ColumnText(4),
				RepositoryID: scanNullText(stmt, 5),
				WorktreeID:   scanNullText(stmt, 6),
				TaskID:       scanNullText(stmt, 7),
				OccurredAtUS: stmt.ColumnInt64(9),
				IngestedAtUS: stmt.ColumnInt64(10),
				UpdatedSeq:   stmt.ColumnInt64(11),
				PayloadJSON:  stmt.ColumnText(12),
			},
			auxID: scanNullText(stmt, 8),
		})
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return nil, false, stepErr
	}

	taskCache := make(map[string]bool)
	all := make([]MemoryBrowseItem, 0, len(raw))
	for _, rw := range raw {
		ok, err := r.isMemoryPayloadReadable(rw.item.Kind, rw.item.TaskID, rw.auxID, rw.item.PayloadJSON, taskCache)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			continue
		}
		all = append(all, rw.item)
	}

	return sliceAfterCursor(all, q.After != nil, func(item MemoryBrowseItem) bool {
		return item.RowID == q.After.RowID &&
			item.UpdatedSeq == q.After.SourceEventSeq &&
			((q.Order != MemoryOrderEventNewest && q.Order != MemoryOrderEventOldest) ||
				item.OccurredAtUS == q.After.EventTimeUS)
	}, limit, "memory browse cursor not verified")
}

type OverviewQuery struct {
	SelectionKind string
	RepositoryID  string
	WorktreeID    string
	TaskID        string
	IncludeGlobal bool
	UseEventTime  bool
	TimeBasis     string
	FromTimeUS    *int64
	UntilTimeUS   *int64
	Limit         int
}

type (
	OverviewReviewQuery = OverviewQuery
	OverviewWorkQuery   = OverviewQuery
)

type OverviewReviewResult struct {
	Items      []InboxItem
	TotalCount int64
}

func resolveOverviewSelectionKind(selKind, repoID, wtID, taskID string) string {
	if selKind != "" {
		return selKind
	}
	switch {
	case taskID != "":
		return "task"
	case wtID != "":
		return "worktree"
	case repoID != "":
		return "repository"
	default:
		return "all"
	}
}

func matchesOverviewReviewScope(it InboxItem, q OverviewReviewQuery) bool {
	selKind := resolveOverviewSelectionKind(q.SelectionKind, q.RepositoryID, q.WorktreeID, q.TaskID)
	switch selKind {
	case "all":
		return true
	case "global":
		return it.ScopeKind == "global" && it.RepositoryID == nil && it.WorktreeID == nil
	case "unassigned":
		return it.RepositoryID == nil && it.WorktreeID == nil && it.ScopeKind != "global"
	case "repository":
		if it.RepositoryID != nil && *it.RepositoryID == q.RepositoryID {
			return true
		}
		return q.IncludeGlobal && it.ScopeKind == "global"
	case "worktree":
		if it.WorktreeID != nil && *it.WorktreeID == q.WorktreeID {
			return true
		}
		return q.IncludeGlobal && it.ScopeKind == "global"
	case "task":
		if it.TaskID != nil && *it.TaskID == q.TaskID {
			return true
		}
		return q.IncludeGlobal && it.ScopeKind == "global"
	default:
		return false
	}
}

func matchesOverviewReviewTime(it InboxItem, q OverviewReviewQuery) bool {
	if q.FromTimeUS == nil && q.UntilTimeUS == nil {
		return true
	}
	ts := it.OccurredAtUS
	if q.TimeBasis == "recorded" {
		ts = it.IngestedAtUS
	}
	if q.FromTimeUS != nil && ts < *q.FromTimeUS {
		return false
	}
	if q.UntilTimeUS != nil && ts > *q.UntilTimeUS {
		return false
	}
	return true
}

func (r *ReadTx) ListOverviewReviewPage(q OverviewReviewQuery) (*OverviewReviewResult, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 32
	}
	if q.TimeBasis != "" && q.TimeBasis != "event" && q.TimeBasis != "recorded" {
		return nil, fmt.Errorf("%w: unknown overview review time basis %q", ErrInvalidInput, q.TimeBasis)
	}
	if resolveOverviewSelectionKind(q.SelectionKind, q.RepositoryID, q.WorktreeID, q.TaskID) == "task" {
		ok, err := r.IsTaskReadable(q.TaskID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return &OverviewReviewResult{}, nil
		}
	}
	all, err := r.collectInboxItems(true)
	if err != nil {
		return nil, err
	}
	filtered := make([]InboxItem, 0, len(all))
	for _, it := range all {
		if !matchesOverviewReviewScope(it, q) || !matchesOverviewReviewTime(it, q) {
			continue
		}
		filtered = append(filtered, it)
	}
	totalCount := int64(len(filtered))
	sort.Slice(filtered, func(i, j int) bool {
		if q.UseEventTime && filtered[i].OccurredAtUS != filtered[j].OccurredAtUS {
			return filtered[i].OccurredAtUS > filtered[j].OccurredAtUS
		}
		if filtered[i].UpdatedSeq != filtered[j].UpdatedSeq {
			return filtered[i].UpdatedSeq > filtered[j].UpdatedSeq
		}
		return filtered[i].RowID < filtered[j].RowID
	})
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}
	return &OverviewReviewResult{Items: filtered, TotalCount: totalCount}, nil
}

type OverviewWorkItem struct {
	Episode WorkEpisode
	LastRun *DerivationRun
}

type OverviewWorkResult struct {
	Items         []OverviewWorkItem
	WorkCount     int64
	OpenWorkCount int64
	LoopCount     int64
}

func (r *ReadTx) ListOverviewWorkQuery(q OverviewWorkQuery) (*OverviewWorkResult, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 32
	}
	selKind := resolveOverviewSelectionKind(q.SelectionKind, q.RepositoryID, q.WorktreeID, q.TaskID)
	if selKind == "global" {
		return &OverviewWorkResult{}, nil
	}

	conds := []string{
		`e.is_current = 1`,
		repoReadableCond("e.repository_id"),
		worktreeReadableCond("e.worktree_id"),
	}
	var args []any
	switch selKind {
	case "all":
	case "unassigned":
		conds = append(conds, `e.repository_id IS NULL AND e.worktree_id IS NULL`)
	case "repository":
		conds = append(conds, `e.repository_id = ?`)
		args = append(args, q.RepositoryID)
	case "worktree":
		conds = append(conds, `e.worktree_id = ?`)
		args = append(args, q.WorktreeID)
	case "task":
		ok, err := r.IsTaskReadable(q.TaskID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return &OverviewWorkResult{}, nil
		}
		conds = append(conds, `e.task_id = ?`)
		args = append(args, q.TaskID)
	default:
		return nil, fmt.Errorf("%w: unknown overview work selection kind %q", ErrInvalidInput, selKind)
	}

	timeCol := `e.occurred_at_us`
	if q.TimeBasis == "recorded" {
		timeCol = `e.ingested_at_us`
	} else if q.TimeBasis != "" && q.TimeBasis != "event" {
		return nil, fmt.Errorf("%w: unknown overview work time basis %q", ErrInvalidInput, q.TimeBasis)
	}
	if q.FromTimeUS != nil {
		conds = append(conds, timeCol+` >= ?`)
		args = append(args, *q.FromTimeUS)
	}
	if q.UntilTimeUS != nil {
		conds = append(conds, timeCol+` <= ?`)
		args = append(args, *q.UntilTimeUS)
	}

	baseWhere := strings.Join(conds, ` AND `)
	orderBy := `e.updated_seq DESC, e.revision_id ASC`
	if q.UseEventTime {
		orderBy = `e.occurred_at_us DESC, e.updated_seq DESC, e.revision_id ASC`
	}

	stmt, _, err := r.conn.Prepare(`
		SELECT e.revision_id, e.episode_id, e.is_current, e.task_id, e.workstream_id, e.repository_id, e.worktree_id,
		       e.lifecycle_status, e.boundary_status, e.source_watermark, e.semantic_watermark,
		       e.has_open_loops, e.open_loop_count, e.actionable, e.started_at_us, e.ended_at_us,
		       e.occurred_at_us, e.ingested_at_us, e.updated_seq, e.payload_json
		FROM work_episodes e
		WHERE ` + baseWhere + `
		ORDER BY ` + orderBy + `
	`)
	if err != nil {
		return nil, err
	}
	if err := bindAnyArgs(stmt, args); err != nil {
		stmt.Close()
		return nil, err
	}

	var allEps []WorkEpisode
	for stmt.Step() {
		allEps = append(allEps, scanWorkEpisode(stmt))
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return nil, stepErr
	}

	taskCache := make(map[string]bool)
	var (
		workCount     int64
		openWorkCount int64
		loopCount     int64
		openEps       []WorkEpisode
	)
	for _, ep := range allEps {
		ok, err := r.isTaskReadableCached(ep.TaskID, taskCache)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		workCount++
		if ep.HasOpenLoops {
			openWorkCount++
			loopCount += ep.OpenLoopCount
			if len(openEps) < limit {
				openEps = append(openEps, ep)
			}
		}
	}

	items := make([]OverviewWorkItem, 0, len(openEps))
	for _, ep := range openEps {
		lastRun, err := r.getLatestDerivationRun(ep.EpisodeID)
		if err != nil {
			return nil, err
		}
		items = append(items, OverviewWorkItem{Episode: ep, LastRun: lastRun})
	}
	return &OverviewWorkResult{
		Items:         items,
		WorkCount:     workCount,
		OpenWorkCount: openWorkCount,
		LoopCount:     loopCount,
	}, nil
}

func (r *ReadTx) getLatestDerivationRun(episodeID string) (*DerivationRun, error) {
	run, err := queryOne(r.conn, `
		SELECT derivation_run_id, episode_id, episode_revision_id, to_watermark, status,
		       fingerprint, created_at_us, updated_seq, usage_json, payload_json
		FROM derivation_runs
		WHERE episode_id = ?
		ORDER BY created_at_us DESC, derivation_run_id DESC
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (DerivationRun, error) {
		return DerivationRun{
			DerivationRunID:   stmt.ColumnText(0),
			EpisodeID:         scanNullText(stmt, 1),
			EpisodeRevisionID: scanNullText(stmt, 2),
			ToWatermark:       stmt.ColumnInt64(3),
			Status:            stmt.ColumnText(4),
			Fingerprint:       scanNullBlob(stmt, 5),
			CreatedAtUS:       stmt.ColumnInt64(6),
			UpdatedSeq:        stmt.ColumnInt64(7),
			UsageJSON:         stmt.ColumnText(8),
			PayloadJSON:       stmt.ColumnText(9),
		}, nil
	}, episodeID)
	if err != nil {
		if err == ErrNotFound {
			return nil, nil
		}
		return nil, err
	}
	return &run, nil
}

type ReferenceItem struct {
	StableKey   string
	Kind        string
	RevisionID  string
	UpdatedSeq  int64
	PayloadJSON string
}

func (r *ReadTx) ListReferences(afterStableKey string, limit int) ([]ReferenceItem, bool, error) {
	if limit <= 0 {
		limit = 64
	}
	q := `
		SELECT stable_key, kind, revision_id, updated_seq, payload_json FROM (
			SELECT p.proposal_id AS stable_key, 'proposal' AS kind, p.proposal_revision_id AS revision_id, p.updated_seq, p.payload_json
			FROM proposals p
			WHERE p.is_current = 1
			  AND (p.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = p.repository_id))

			UNION ALL
			SELECT a.atom_id AS stable_key, 'atom' AS kind, a.revision_id, a.updated_seq, a.payload_json
			FROM atoms a
			WHERE a.is_current = 1
			  AND (a.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = a.repository_id))

			UNION ALL
			SELECT pr.procedure_id AS stable_key, 'procedure' AS kind, pr.revision_id, pr.updated_seq, pr.payload_json
			FROM procedures pr
			WHERE pr.is_current = 1
			  AND (pr.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = pr.repository_id))

			UNION ALL
			SELECT c.core_membership_id AS stable_key, 'core_membership' AS kind, c.membership_revision_id AS revision_id, c.updated_seq, c.payload_json
			FROM core_memberships c
			WHERE c.is_current = 1
			  AND (c.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = c.repository_id))

			UNION ALL
			SELECT d.semantic_digest_id AS stable_key, 'semantic_digest' AS kind, d.semantic_digest_id AS revision_id, d.updated_seq, d.payload_json
			FROM semantic_digests d
			WHERE (d.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = d.repository_id))
		)
		ORDER BY updated_seq DESC, stable_key DESC
	`
	all, err := queryAll(r.conn, q, func(stmt *sqlite3.Stmt) (ReferenceItem, error) {
		return ReferenceItem{
			StableKey:   stmt.ColumnText(0),
			Kind:        stmt.ColumnText(1),
			RevisionID:  stmt.ColumnText(2),
			UpdatedSeq:  stmt.ColumnInt64(3),
			PayloadJSON: stmt.ColumnText(4),
		}, nil
	})
	if err != nil {
		return nil, false, err
	}
	return sliceAfterCursor(all, afterStableKey != "",
		func(it ReferenceItem) bool { return it.StableKey == afterStableKey },
		limit, fmt.Sprintf("reference cursor %q not found", afterStableKey))
}

type RevisionCursor struct {
	UpdatedSeq int64
	RevisionID string
}

type RevisionItem struct {
	Kind        string
	ObjectID    string
	RevisionID  string
	IsCurrent   bool
	UpdatedSeq  int64
	PayloadJSON string
}

func revisionLineageReadableSQL(kind, objectID string) (selectSQL string, args []any, err error) {
	var from, conds string
	switch kind {
	case "atom":
		from = `atoms a`
		selectSQL = `SELECT 'atom', a.atom_id, a.revision_id, a.is_current, a.updated_seq,` +
			` a.payload_json, a.task_id, NULL FROM ` + from
		conds = repoReadableCond("a.repository_id") + ` AND ` + worktreeReadableCond("a.worktree_id")
		if objectID != "" {
			conds += ` AND a.atom_id = ?`
			args = append(args, objectID)
		}
	case "proposal":
		from = `proposals p`
		selectSQL = `SELECT 'proposal', p.proposal_id, p.proposal_revision_id, p.is_current, p.updated_seq,` +
			` p.payload_json, p.task_id, p.base_revision_id FROM ` + from
		conds = repoReadableCond("p.repository_id") + ` AND ` + worktreeReadableCond("p.worktree_id")
		if objectID != "" {
			conds += ` AND p.proposal_id = ?`
			args = append(args, objectID)
		}
	case "procedure":
		from = `procedures pr`
		selectSQL = `SELECT 'procedure', pr.procedure_id, pr.revision_id, pr.is_current, pr.updated_seq,` +
			` pr.payload_json, NULL, NULL FROM ` + from
		conds = repoReadableCond("pr.repository_id") + ` AND ` + worktreeReadableCond("pr.worktree_id")
		if objectID != "" {
			conds += ` AND pr.procedure_id = ?`
			args = append(args, objectID)
		}
	case "core_membership":
		from = `core_memberships c`
		selectSQL = `SELECT 'core_membership', c.core_membership_id, c.membership_revision_id, c.is_current,` +
			` c.updated_seq, c.payload_json, NULL, NULL FROM ` + from
		conds = repoReadableCond("c.repository_id")
		if objectID != "" {
			conds += ` AND c.core_membership_id = ?`
			args = append(args, objectID)
		}
	case "semantic_digest":
		from = `semantic_digests d`
		selectSQL = `SELECT 'semantic_digest', d.semantic_digest_id, d.semantic_digest_id, 1, d.updated_seq,` +
			` d.payload_json, d.task_id, d.episode_id FROM ` + from
		conds = repoReadableCond("d.repository_id") + ` AND ` + worktreeReadableCond("d.worktree_id")
		if objectID != "" {
			conds += ` AND d.semantic_digest_id = ?`
			args = append(args, objectID)
		}
	default:
		return "", nil, fmt.Errorf("%w: unknown revision lineage kind %q", ErrInvalidInput, kind)
	}
	selectSQL += ` WHERE ` + conds + ` ORDER BY updated_seq DESC, 3 ASC`
	return selectSQL, args, nil
}

func (r *ReadTx) collectReadableRevisions(kind, objectID string) ([]RevisionItem, error) {
	q, args, err := revisionLineageReadableSQL(kind, objectID)
	if err != nil {
		return nil, err
	}
	stmt, _, err := r.conn.Prepare(q)
	if err != nil {
		return nil, err
	}
	if err := bindAnyArgs(stmt, args); err != nil {
		stmt.Close()
		return nil, err
	}
	type rawRevRow struct {
		item   RevisionItem
		taskID *string
		auxID  *string
	}
	raw := make([]rawRevRow, 0)
	for stmt.Step() {
		raw = append(raw, rawRevRow{
			item: RevisionItem{
				Kind:        stmt.ColumnText(0),
				ObjectID:    stmt.ColumnText(1),
				RevisionID:  stmt.ColumnText(2),
				IsCurrent:   scanBool(stmt, 3),
				UpdatedSeq:  stmt.ColumnInt64(4),
				PayloadJSON: stmt.ColumnText(5),
			},
			taskID: scanNullText(stmt, 6),
			auxID:  scanNullText(stmt, 7),
		})
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return nil, stepErr
	}

	taskCache := make(map[string]bool)
	all := make([]RevisionItem, 0, len(raw))
	for _, rw := range raw {
		ok, err := r.isMemoryPayloadReadable(rw.item.Kind, rw.taskID, rw.auxID, rw.item.PayloadJSON, taskCache)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		all = append(all, rw.item)
	}
	return all, nil
}

func (r *ReadTx) CountReadableRevisions(kind, objectID string) (int64, error) {
	all, err := r.collectReadableRevisions(kind, objectID)
	if err != nil {
		return 0, err
	}
	return int64(len(all)), nil
}

func (r *ReadTx) ListRevisions(kind, objectID string, after *RevisionCursor, limit int) ([]RevisionItem, bool, error) {
	if limit <= 0 {
		limit = 64
	}
	all, err := r.collectReadableRevisions(kind, objectID)
	if err != nil {
		return nil, false, err
	}

	return sliceAfterCursor(all, after != nil, func(item RevisionItem) bool {
		return item.UpdatedSeq == after.UpdatedSeq && item.RevisionID == after.RevisionID
	}, limit, "revision cursor not found")
}
