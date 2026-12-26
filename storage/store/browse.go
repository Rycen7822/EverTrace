package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"evertrace/storage/sqlite"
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
		` AND (r.user_disabled = 1 OR r.trust_revoked = 1))))`
}

func worktreeReadableCond(col string) string {
	return `(` + col + ` IS NULL OR (` +
		`NOT EXISTS (` +
		`SELECT 1 FROM worktrees w JOIN scope_purges sp ON sp.repository_id = w.repository_id` +
		` WHERE w.worktree_id = ` + col + ` AND w.is_current = 1)` +
		` AND NOT EXISTS (` +
		`SELECT 1 FROM worktrees w JOIN repositories r ON r.repository_id = w.repository_id` +
		` WHERE w.worktree_id = ` + col + ` AND w.is_current = 1` +
		` AND (r.user_disabled = 1 OR r.trust_revoked = 1))))`
}

func repoBlockedCond(col string) string {
	return `(` + col + ` IS NOT NULL AND (` +
		`EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = ` + col + `)` +
		` OR EXISTS (SELECT 1 FROM repositories r WHERE r.repository_id = ` + col +
		` AND (r.user_disabled = 1 OR r.trust_revoked = 1))))`
}

func worktreeBlockedCond(col string) string {
	return `(` + col + ` IS NOT NULL AND (` +
		`EXISTS (SELECT 1 FROM worktrees w JOIN scope_purges sp ON sp.repository_id = w.repository_id` +
		` WHERE w.worktree_id = ` + col + ` AND w.is_current = 1)` +
		` OR EXISTS (SELECT 1 FROM worktrees w JOIN repositories r ON r.repository_id = w.repository_id` +
		` WHERE w.worktree_id = ` + col + ` AND w.is_current = 1` +
		` AND (r.user_disabled = 1 OR r.trust_revoked = 1))))`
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
		` OR ` + worktreeBlockedCond("sr_chk.worktree_id") + `))`
}

func sessionReadableCond(col string) string {
	return `NOT EXISTS (` +
		`SELECT 1 FROM sessions s_chk` +
		` WHERE s_chk.session_id = ` + col +
		` AND (` + repoBlockedCond("s_chk.resolved_repository_id") +
		` OR ` + worktreeBlockedCond("s_chk.resolved_worktree_id") +
		` OR ` + repoBlockedCond("s_chk.prospective_repository_id") +
		` OR ` + worktreeBlockedCond("s_chk.prospective_worktree_id") + `))`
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
	if err := sqlite.ForEach(r.conn, `
		SELECT task_id FROM work_episodes WHERE worktree_id = ?
		UNION
		SELECT primary_task_id FROM work_bindings WHERE worktree_id = ? AND primary_task_id IS NOT NULL
	`, func(stmt *sqlite3.Stmt) error {
		if tid := sqlite.ScanNullText(stmt, 0); tid != nil {
			addTask(*tid)
		}
		return nil
	}, worktreeID, worktreeID); err != nil {
		return nil, err
	}

	if err := sqlite.ForEach(r.conn, `SELECT task_id, payload_json FROM tasks WHERE is_current = 1`, func(stmt *sqlite3.Stmt) error {
		tid := stmt.ColumnText(0)
		var tp taskScopePayload
		if json.Unmarshal([]byte(stmt.ColumnText(1)), &tp) != nil {
			return nil
		}
		for _, w := range tp.topLevelWorktreeIDs() {
			if w == worktreeID {
				addTask(tid)
				return nil
			}
		}
		for _, sm := range tp.ScopeMemberships {
			for _, w := range sm.worktreeIDs() {
				if w == worktreeID {
					addTask(tid)
					return nil
				}
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return sortedKeys(taskSet), nil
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
		if err != nil || blocked {
			return !blocked, err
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
		if err != nil || purged {
			return purged, err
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

// isTaskAndBaseReadable checks denormalized task_id / episode_id / base_revision_id columns without JSON unmarshaling.
func (r *ReadTx) isTaskAndBaseReadable(taskID, auxID *string, taskCache map[string]bool) (bool, error) {
	if taskID != nil && *taskID != "" {
		ok, err := r.isTaskReadableCached(*taskID, taskCache)
		if err != nil || !ok {
			return ok, err
		}
	}
	if auxID == nil || *auxID == "" {
		return true, nil
	}
	ref := *auxID
	type scopeRow struct{ repo, wt, task string }
	var q string
	var args []any
	if strings.HasPrefix(ref, "ep:") {
		q = `SELECT COALESCE(repository_id,''), COALESCE(worktree_id,''), COALESCE(task_id,'')
			FROM work_episodes WHERE episode_id = ? AND is_current = 1 LIMIT 1`
		args = []any{ref}
	} else {
		q = `SELECT COALESCE(repository_id,''), COALESCE(worktree_id,''), COALESCE(task_id,'') FROM atoms WHERE revision_id = ?
			UNION ALL
			SELECT COALESCE(repository_id,''), COALESCE(worktree_id,''), '' FROM procedures WHERE revision_id = ?
			UNION ALL
			SELECT COALESCE(repository_id,''), '', '' FROM core_memberships WHERE membership_revision_id = ?
			UNION ALL
			SELECT COALESCE(repository_id,''), COALESCE(worktree_id,''), COALESCE(task_id,'') FROM work_episodes WHERE revision_id = ?
			LIMIT 1`
		args = []any{ref, ref, ref, ref}
	}
	row, err := sqlite.QueryOne(r.conn, q, func(stmt *sqlite3.Stmt) (scopeRow, error) {
		return scopeRow{stmt.ColumnText(0), stmt.ColumnText(1), stmt.ColumnText(2)}, nil
	}, args...)
	if errors.Is(err, sqlite.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return r.isScopeTupleReadable(row.repo, row.wt, row.task, taskCache)
}

func (r *ReadTx) collectInboxItems() ([]InboxItem, error) {
	type rawInbox struct {
		item  InboxItem
		auxID *string
	}
	q := `
		SELECT row_id, item_kind, object_id, scope_kind, repository_id, worktree_id, task_id,
		       aux_id, updated_seq, occurred_at_us, ingested_at_us, payload_json FROM (
			SELECT 'proposal:' || p.proposal_revision_id AS row_id, 'proposal' AS item_kind,
			       p.proposal_id AS object_id,
			       COALESCE(NULLIF(p.scope_kind, ''),
			         CASE
			           WHEN p.task_id IS NOT NULL THEN 'task'
			           WHEN p.worktree_id IS NOT NULL THEN 'worktree'
			           WHEN p.repository_id IS NOT NULL THEN 'repository'
			           ELSE 'global'
			         END) AS scope_kind,
			       p.repository_id, p.worktree_id, p.task_id, p.base_revision_id AS aux_id,
			       p.updated_seq, p.occurred_at_us, p.ingested_at_us, p.payload_json
			FROM proposals p
			WHERE p.is_current = 1
			  AND p.status IN ('pending', 'deferred')
			  AND ` + repoReadableCond("p.repository_id") + `
			  AND ` + worktreeReadableCond("p.worktree_id") + `
			  AND (p.target_id IS NULL OR NOT EXISTS (
			    SELECT 1 FROM object_deletions od WHERE od.target_kind = p.target_kind AND od.target_id = p.target_id
			  ))

			UNION ALL
			SELECT 'work_episode:' || ep.revision_id AS row_id, 'work_episode' AS item_kind,
			       ep.episode_id AS object_id,
			       CASE
			         WHEN ep.task_id <> '' THEN 'task'
			         WHEN ep.worktree_id IS NOT NULL THEN 'worktree'
			         WHEN ep.repository_id IS NOT NULL THEN 'repository'
			         ELSE 'unassigned'
			       END AS scope_kind,
			       ep.repository_id, ep.worktree_id, NULLIF(ep.task_id, '') AS task_id, NULL AS aux_id,
			       ep.updated_seq, ep.occurred_at_us, ep.ingested_at_us, ep.payload_json
			FROM work_episodes ep
			WHERE ep.is_current = 1 AND ep.actionable = 1 AND ep.boundary_status <> 'workstream'
			  AND ` + repoReadableCond("ep.repository_id") + `
			  AND ` + worktreeReadableCond("ep.worktree_id") + `

			UNION ALL
			SELECT 'support_contract:' || sc.support_contract_revision_id AS row_id, 'support_contract' AS item_kind,
			       sc.support_contract_revision_id AS object_id, 'unassigned' AS scope_kind,
			       NULL AS repository_id, NULL AS worktree_id, NULL AS task_id, NULL AS aux_id,
			       sc.updated_seq, 0 AS occurred_at_us, 0 AS ingested_at_us, sc.contract_json AS payload_json
			FROM support_contracts sc
			WHERE sc.validation_state IN ('revalidation_pending', 'insufficient', 'invalidated')
		)
	`
	raw, err := sqlite.QueryAll(r.conn, q, func(stmt *sqlite3.Stmt) (rawInbox, error) {
		return rawInbox{
			item: InboxItem{
				RowID:        stmt.ColumnText(0),
				ItemKind:     stmt.ColumnText(1),
				ObjectID:     stmt.ColumnText(2),
				ScopeKind:    stmt.ColumnText(3),
				RepositoryID: sqlite.ScanNullText(stmt, 4),
				WorktreeID:   sqlite.ScanNullText(stmt, 5),
				TaskID:       sqlite.ScanNullText(stmt, 6),
				UpdatedSeq:   stmt.ColumnInt64(8),
				OccurredAtUS: stmt.ColumnInt64(9),
				IngestedAtUS: stmt.ColumnInt64(10),
				PayloadJSON:  stmt.ColumnText(11),
			},
			auxID: sqlite.ScanNullText(stmt, 7),
		}, nil
	})
	if err != nil {
		return nil, err
	}
	taskCache := make(map[string]bool)
	out := make([]InboxItem, 0, len(raw))
	for _, rw := range raw {
		ok, err := r.isTaskAndBaseReadable(rw.item.TaskID, rw.auxID, taskCache)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, rw.item)
		}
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

const scopeUnionSQL = `
	SELECT 0 AS kind_tier, 'repository' AS kind, r.repository_id AS id, r.repository_id AS repository_id,
	       r.updated_seq,
	       EXISTS (SELECT 1 FROM worktrees w WHERE w.repository_id = r.repository_id AND w.is_current = 1) AS has_children,
	       r.payload_json
	FROM repositories r
	WHERE NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = r.repository_id)

	UNION ALL
	SELECT 1 AS kind_tier, 'task' AS kind, t.task_id AS id, NULL AS repository_id,
	       t.updated_seq,
	       EXISTS (SELECT 1 FROM work_episodes e WHERE e.task_id = t.task_id AND e.is_current = 1) AS has_children,
	       t.payload_json
	FROM tasks t
	WHERE t.is_current = 1
	  AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'task' AND od.target_id = t.task_id)

	UNION ALL
	SELECT 2 AS kind_tier, 'worktree' AS kind, w.worktree_id AS id, w.repository_id AS repository_id,
	       w.updated_seq,
	       0 AS has_children,
	       w.payload_json
	FROM worktrees w
	WHERE w.is_current = 1
	  AND NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = w.repository_id)
`

func scanScopeItem(stmt *sqlite3.Stmt) (ScopeDirectoryItem, error) {
	kind := stmt.ColumnText(1)
	id := stmt.ColumnText(2)
	return ScopeDirectoryItem{
		CursorKey:    "object:work:" + kind + ":" + id,
		KindTier:     int(stmt.ColumnInt64(0)),
		Kind:         kind,
		ID:           id,
		RepositoryID: sqlite.ScanNullText(stmt, 3),
		UpdatedSeq:   stmt.ColumnInt64(4),
		HasChildren:  sqlite.ScanBool(stmt, 5),
		PayloadJSON:  stmt.ColumnText(6),
	}, nil
}

func (r *ReadTx) ListScopes(afterCursor string, limit int) ([]ScopeDirectoryItem, bool, error) {
	if limit <= 0 || limit > 64 {
		limit = 64
	}
	taskPurgedCache := make(map[string]bool)
	var (
		hasCursor bool
		curTier   int
		curSeq    int64
		curID     string
	)
	if afterCursor != "" {
		cItem, err := sqlite.QueryOne(r.conn,
			`SELECT kind_tier, kind, id, repository_id, updated_seq, has_children, payload_json
			 FROM (`+scopeUnionSQL+`) s WHERE 'object:work:' || s.kind || ':' || s.id = ? LIMIT 1`,
			scanScopeItem, afterCursor)
		if err != nil {
			if errors.Is(err, sqlite.ErrNotFound) {
				return nil, false, fmt.Errorf("%w: scope cursor %q not found", ErrInvalidInput, afterCursor)
			}
			return nil, false, err
		}
		if cItem.Kind == "task" {
			purged, pErr := r.isTaskPurgedCached(cItem.ID, taskPurgedCache)
			if pErr != nil {
				return nil, false, pErr
			}
			if purged {
				return nil, false, fmt.Errorf("%w: scope cursor %q not found", ErrInvalidInput, afterCursor)
			}
		}
		hasCursor, curTier, curSeq, curID = true, cItem.KindTier, cItem.UpdatedSeq, cItem.ID
	}

	batchSize := limit + 1
	out := make([]ScopeDirectoryItem, 0, batchSize)
	for len(out) < batchSize {
		q := `SELECT kind_tier, kind, id, repository_id, updated_seq, has_children, payload_json FROM (` + scopeUnionSQL + `) s`
		var args []any
		if hasCursor {
			q += ` WHERE (s.kind_tier > ? OR (s.kind_tier = ? AND (s.updated_seq < ? OR (s.updated_seq = ? AND s.id < ?))))`
			args = append(args, curTier, curTier, curSeq, curSeq, curID)
		}
		q += ` ORDER BY s.kind_tier ASC, s.updated_seq DESC, s.id DESC LIMIT ?`
		args = append(args, int64(batchSize))
		batch, err := sqlite.QueryAll(r.conn, q, scanScopeItem, args...)
		if err != nil {
			return nil, false, err
		}
		if len(batch) == 0 {
			break
		}
		for _, item := range batch {
			if item.Kind == "task" {
				purged, pErr := r.isTaskPurgedCached(item.ID, taskPurgedCache)
				if pErr != nil {
					return nil, false, pErr
				}
				if purged {
					continue
				}
			}
			out = append(out, item)
			if len(out) >= batchSize {
				break
			}
		}
		if len(batch) < batchSize {
			break
		}
		last := batch[len(batch)-1]
		hasCursor, curTier, curSeq, curID = true, last.KindTier, last.UpdatedSeq, last.ID
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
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

func memoryBrowseUnionParts(filter MemoryBrowseFilter) []string {
	var parts []string
	include := func(k string) bool {
		switch filter {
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
			  AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'atom' AND od.target_id = a.atom_id)`)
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
			  AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'procedure' AND od.target_id = p.procedure_id)`)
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
			  AND NOT EXISTS (SELECT 1 FROM object_deletions od WHERE od.target_kind = 'core_membership' AND od.target_id = c.core_membership_id)`)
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
			  AND `+worktreeReadableCond("d.worktree_id"))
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
			  AND `+worktreeReadableCond("pr.worktree_id"))
	}
	return parts
}

func memoryBrowseKeysetClause(order MemoryBrowseOrder, cur MemoryBrowseCursor) (string, []any, error) {
	switch order {
	case MemoryOrderRecordedNewest:
		return `(m.updated_seq < ? OR (m.updated_seq = ? AND m.row_id > ?))`,
			[]any{cur.SourceEventSeq, cur.SourceEventSeq, cur.RowID}, nil
	case MemoryOrderRecordedOldest:
		return `(m.updated_seq > ? OR (m.updated_seq = ? AND m.row_id > ?))`,
			[]any{cur.SourceEventSeq, cur.SourceEventSeq, cur.RowID}, nil
	case MemoryOrderEventNewest:
		return `(m.occurred_at_us < ? OR (m.occurred_at_us = ? AND (m.updated_seq < ? OR (m.updated_seq = ? AND m.row_id > ?))))`,
			[]any{cur.EventTimeUS, cur.EventTimeUS, cur.SourceEventSeq, cur.SourceEventSeq, cur.RowID}, nil
	case MemoryOrderEventOldest:
		return `(m.occurred_at_us > ? OR (m.occurred_at_us = ? AND (m.updated_seq > ? OR (m.updated_seq = ? AND m.row_id > ?))))`,
			[]any{cur.EventTimeUS, cur.EventTimeUS, cur.SourceEventSeq, cur.SourceEventSeq, cur.RowID}, nil
	default:
		return "", nil, fmt.Errorf("%w: unknown memory browse order %q", ErrInvalidInput, order)
	}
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
	parts := memoryBrowseUnionParts(q.Filter)
	if len(parts) == 0 {
		return nil, false, fmt.Errorf("%w: unknown memory browse filter %q", ErrInvalidInput, q.Filter)
	}

	var baseConds []string
	var baseArgs []any
	if q.RepositoryID != "" || q.WorktreeID != "" || q.TaskID != "" {
		var scopeParts []string
		if q.TaskID != "" {
			scopeParts = append(scopeParts, `m.task_id = ?`)
			baseArgs = append(baseArgs, q.TaskID)
		}
		if q.WorktreeID != "" {
			scopeParts = append(scopeParts, `m.worktree_id = ?`)
			baseArgs = append(baseArgs, q.WorktreeID)
		}
		if q.RepositoryID != "" {
			scopeParts = append(scopeParts, `m.repository_id = ?`)
			baseArgs = append(baseArgs, q.RepositoryID)
		}
		if q.IncludeGlobal {
			scopeParts = append(scopeParts, `m.scope_kind = 'global'`)
		}
		baseConds = append(baseConds, `(`+strings.Join(scopeParts, ` OR `)+`)`)
	}
	timeCol := `m.occurred_at_us`
	if q.TimeBasis == "recorded" {
		timeCol = `m.ingested_at_us`
	} else if q.TimeBasis != "" && q.TimeBasis != "event" {
		return nil, false, fmt.Errorf("%w: unknown memory browse time basis %q", ErrInvalidInput, q.TimeBasis)
	}
	if q.FromTimeUS != nil {
		baseConds = append(baseConds, timeCol+` >= ?`)
		baseArgs = append(baseArgs, *q.FromTimeUS)
	}
	if q.UntilTimeUS != nil {
		baseConds = append(baseConds, timeCol+` <= ?`)
		baseArgs = append(baseArgs, *q.UntilTimeUS)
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

	type rawBrowseRow struct {
		item  MemoryBrowseItem
		auxID *string
	}
	scanBrowse := func(stmt *sqlite3.Stmt) (rawBrowseRow, error) {
		return rawBrowseRow{
			item: MemoryBrowseItem{
				RowID:        stmt.ColumnText(0),
				Kind:         stmt.ColumnText(1),
				ObjectID:     stmt.ColumnText(2),
				RevisionID:   stmt.ColumnText(3),
				ScopeKind:    stmt.ColumnText(4),
				RepositoryID: sqlite.ScanNullText(stmt, 5),
				WorktreeID:   sqlite.ScanNullText(stmt, 6),
				TaskID:       sqlite.ScanNullText(stmt, 7),
				OccurredAtUS: stmt.ColumnInt64(9),
				IngestedAtUS: stmt.ColumnInt64(10),
				UpdatedSeq:   stmt.ColumnInt64(11),
				PayloadJSON:  stmt.ColumnText(12),
			},
			auxID: sqlite.ScanNullText(stmt, 8),
		}, nil
	}

	fromSQL := `SELECT m.row_id, m.kind, m.object_id, m.revision_id, m.scope_kind,` +
		` m.repository_id, m.worktree_id, m.task_id, m.aux_id,` +
		` m.occurred_at_us, m.ingested_at_us, m.updated_seq, m.payload_json FROM (` +
		strings.Join(parts, ` UNION ALL `) + `) m`

	taskCache := make(map[string]bool)
	var cur *MemoryBrowseCursor
	if q.After != nil {
		vConds := append(append([]string(nil), baseConds...), `m.row_id = ?`)
		vArgs := append(append([]any(nil), baseArgs...), q.After.RowID)
		anchor, err := sqlite.QueryOne(r.conn, fromSQL+` WHERE `+strings.Join(vConds, ` AND `)+` LIMIT 1`, scanBrowse, vArgs...)
		if err != nil {
			if errors.Is(err, sqlite.ErrNotFound) {
				return nil, false, fmt.Errorf("%w: memory browse cursor not verified", ErrInvalidInput)
			}
			return nil, false, err
		}
		ok, err := r.isTaskAndBaseReadable(anchor.item.TaskID, anchor.auxID, taskCache)
		if err != nil {
			return nil, false, err
		}
		if !ok || anchor.item.UpdatedSeq != q.After.SourceEventSeq ||
			((q.Order == MemoryOrderEventNewest || q.Order == MemoryOrderEventOldest) && anchor.item.OccurredAtUS != q.After.EventTimeUS) {
			return nil, false, fmt.Errorf("%w: memory browse cursor not verified", ErrInvalidInput)
		}
		c := *q.After
		cur = &c
	}

	batchSize := limit + 1
	out := make([]MemoryBrowseItem, 0, batchSize)
	for len(out) < batchSize {
		conds := append([]string(nil), baseConds...)
		args := append([]any(nil), baseArgs...)
		if cur != nil {
			ks, kArgs, err := memoryBrowseKeysetClause(q.Order, *cur)
			if err != nil {
				return nil, false, err
			}
			conds = append(conds, ks)
			args = append(args, kArgs...)
		}
		sqlStr := fromSQL
		if len(conds) > 0 {
			sqlStr += ` WHERE ` + strings.Join(conds, ` AND `)
		}
		sqlStr += ` ` + orderSQL + ` LIMIT ?`
		args = append(args, int64(batchSize))

		batch, err := sqlite.QueryAll(r.conn, sqlStr, scanBrowse, args...)
		if err != nil {
			return nil, false, err
		}
		if len(batch) == 0 {
			break
		}
		for _, rw := range batch {
			ok, err := r.isTaskAndBaseReadable(rw.item.TaskID, rw.auxID, taskCache)
			if err != nil {
				return nil, false, err
			}
			if !ok {
				continue
			}
			out = append(out, rw.item)
			if len(out) >= batchSize {
				break
			}
		}
		if len(batch) < batchSize {
			break
		}
		last := batch[len(batch)-1].item
		cur = &MemoryBrowseCursor{EventTimeUS: last.OccurredAtUS, SourceEventSeq: last.UpdatedSeq, RowID: last.RowID}
	}

	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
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
	switch resolveOverviewSelectionKind(q.SelectionKind, q.RepositoryID, q.WorktreeID, q.TaskID) {
	case "all":
		return true
	case "global":
		return it.ScopeKind == "global" && it.RepositoryID == nil && it.WorktreeID == nil
	case "unassigned":
		return it.RepositoryID == nil && it.WorktreeID == nil && it.ScopeKind != "global"
	case "repository":
		return (it.RepositoryID != nil && *it.RepositoryID == q.RepositoryID) || (q.IncludeGlobal && it.ScopeKind == "global")
	case "worktree":
		return (it.WorktreeID != nil && *it.WorktreeID == q.WorktreeID) || (q.IncludeGlobal && it.ScopeKind == "global")
	case "task":
		return (it.TaskID != nil && *it.TaskID == q.TaskID) || (q.IncludeGlobal && it.ScopeKind == "global")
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
	return (q.FromTimeUS == nil || ts >= *q.FromTimeUS) && (q.UntilTimeUS == nil || ts <= *q.UntilTimeUS)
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
		if err != nil || !ok {
			return &OverviewReviewResult{}, err
		}
	}
	all, err := r.collectInboxItems()
	if err != nil {
		return nil, err
	}
	filtered := make([]InboxItem, 0, len(all))
	for _, it := range all {
		if matchesOverviewReviewScope(it, q) && matchesOverviewReviewTime(it, q) {
			filtered = append(filtered, it)
		}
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
		`e.boundary_status <> 'workstream'`,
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
		if err != nil || !ok {
			return &OverviewWorkResult{}, err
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

	orderBy := `e.updated_seq DESC, e.revision_id ASC`
	if q.UseEventTime {
		orderBy = `e.occurred_at_us DESC, e.updated_seq DESC, e.revision_id ASC`
	}

	allEps, err := sqlite.QueryAll(r.conn, `
		SELECT e.revision_id, e.episode_id, e.is_current, e.task_id, e.workstream_id, e.repository_id, e.worktree_id,
		       e.lifecycle_status, e.boundary_status, e.source_watermark, e.semantic_watermark,
		       e.has_open_loops, e.open_loop_count, e.actionable, e.started_at_us, e.ended_at_us,
		       e.occurred_at_us, e.ingested_at_us, e.updated_seq, e.payload_json
		FROM work_episodes e
		WHERE `+strings.Join(conds, ` AND `)+`
		ORDER BY `+orderBy,
		func(stmt *sqlite3.Stmt) (WorkEpisode, error) { return scanWorkEpisode(stmt), nil }, args...)
	if err != nil {
		return nil, err
	}

	taskCache := make(map[string]bool)
	var (
		workCount, openWorkCount, loopCount int64
		openEps                             []WorkEpisode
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

	epIDs := make([]string, len(openEps))
	for i, ep := range openEps {
		epIDs[i] = ep.EpisodeID
	}
	runsByEp, err := r.getLatestDerivationRuns(epIDs)
	if err != nil {
		return nil, err
	}
	items := make([]OverviewWorkItem, len(openEps))
	for i, ep := range openEps {
		items[i] = OverviewWorkItem{Episode: ep, LastRun: runsByEp[ep.EpisodeID]}
	}
	return &OverviewWorkResult{
		Items: items, WorkCount: workCount, OpenWorkCount: openWorkCount, LoopCount: loopCount,
	}, nil
}

func (r *ReadTx) getLatestDerivationRuns(episodeIDs []string) (map[string]*DerivationRun, error) {
	unique := uniqueStrings(episodeIDs)
	out := make(map[string]*DerivationRun, len(unique))
	if len(unique) == 0 {
		return out, nil
	}
	err := forEachChunk(unique, scopeBatchSize, func(chunk []string) error {
		q := `
			SELECT derivation_run_id, episode_id, episode_revision_id, to_watermark, status,
			       fingerprint, created_at_us, updated_seq, usage_json, payload_json
			FROM (
				SELECT derivation_run_id, episode_id, episode_revision_id, to_watermark, status,
				       fingerprint, created_at_us, updated_seq, usage_json, payload_json,
				       ROW_NUMBER() OVER (
				           PARTITION BY episode_id
				           ORDER BY created_at_us DESC, derivation_run_id DESC
				       ) AS rn
				FROM derivation_runs
				WHERE episode_id IN (` + sqlite.Placeholders(len(chunk)) + `)
			)
			WHERE rn = 1`
		return sqlite.ForEach(r.conn, q, func(stmt *sqlite3.Stmt) error {
			run := DerivationRun{
				DerivationRunID:   stmt.ColumnText(0),
				EpisodeID:         sqlite.ScanNullText(stmt, 1),
				EpisodeRevisionID: sqlite.ScanNullText(stmt, 2),
				ToWatermark:       stmt.ColumnInt64(3),
				Status:            stmt.ColumnText(4),
				Fingerprint:       sqlite.ScanNullBlob(stmt, 5),
				CreatedAtUS:       stmt.ColumnInt64(6),
				UpdatedSeq:        stmt.ColumnInt64(7),
				UsageJSON:         stmt.ColumnText(8),
				PayloadJSON:       stmt.ColumnText(9),
			}
			if run.EpisodeID != nil {
				cp := run
				out[*run.EpisodeID] = &cp
			}
			return nil
		}, stringsToAny(chunk)...)
	})
	return out, err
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

func revisionLineageSQL(kind, objectID string) (selectSQL, revCol, conds string, args []any, err error) {
	switch kind {
	case "atom":
		selectSQL = `SELECT 'atom', a.atom_id, a.revision_id, a.is_current, a.updated_seq, a.payload_json, a.task_id, NULL FROM atoms a`
		revCol = `a.revision_id`
		conds = repoReadableCond("a.repository_id") + ` AND ` + worktreeReadableCond("a.worktree_id")
		if objectID != "" {
			conds += ` AND a.atom_id = ?`
			args = append(args, objectID)
		}
	case "proposal":
		selectSQL = `SELECT 'proposal', p.proposal_id, p.proposal_revision_id, p.is_current,
			p.updated_seq, p.payload_json, p.task_id, p.base_revision_id FROM proposals p`
		revCol = `p.proposal_revision_id`
		conds = repoReadableCond("p.repository_id") + ` AND ` + worktreeReadableCond("p.worktree_id")
		if objectID != "" {
			conds += ` AND p.proposal_id = ?`
			args = append(args, objectID)
		}
	case "procedure":
		selectSQL = `SELECT 'procedure', pr.procedure_id, pr.revision_id, pr.is_current,
			pr.updated_seq, pr.payload_json, NULL, NULL FROM procedures pr`
		revCol = `pr.revision_id`
		conds = repoReadableCond("pr.repository_id") + ` AND ` + worktreeReadableCond("pr.worktree_id")
		if objectID != "" {
			conds += ` AND pr.procedure_id = ?`
			args = append(args, objectID)
		}
	case "core_membership":
		selectSQL = `SELECT 'core_membership', c.core_membership_id, c.membership_revision_id, c.is_current,
			c.updated_seq, c.payload_json, NULL, NULL FROM core_memberships c`
		revCol = `c.membership_revision_id`
		conds = repoReadableCond("c.repository_id")
		if objectID != "" {
			conds += ` AND c.core_membership_id = ?`
			args = append(args, objectID)
		}
	case "semantic_digest":
		selectSQL = `SELECT 'semantic_digest', d.semantic_digest_id, d.semantic_digest_id, 1,
			d.updated_seq, d.payload_json, d.task_id, d.episode_id FROM semantic_digests d`
		revCol = `d.semantic_digest_id`
		conds = repoReadableCond("d.repository_id") + ` AND ` + worktreeReadableCond("d.worktree_id")
		if objectID != "" {
			conds += ` AND d.semantic_digest_id = ?`
			args = append(args, objectID)
		}
	default:
		return "", "", "", nil, fmt.Errorf("%w: unknown revision lineage kind %q", ErrInvalidInput, kind)
	}
	return selectSQL, revCol, conds, args, nil
}

func (r *ReadTx) ListRevisionsWithTotal(
	ctx context.Context,
	kind, objectID string,
	after *RevisionCursor,
	limit int,
) ([]RevisionItem, int64, bool, error) {
	if ctx == nil {
		ctx = r.ctx
	}
	restore, err := bindReaderCtx(ctx, r)
	if err != nil {
		return nil, 0, false, err
	}
	defer restore()

	if limit <= 0 {
		limit = 64
	}
	selectSQL, revCol, baseConds, baseArgs, err := revisionLineageSQL(kind, objectID)
	if err != nil {
		return nil, 0, false, err
	}

	type rawRevRow struct {
		item          RevisionItem
		taskID, auxID *string
	}
	scanRev := func(stmt *sqlite3.Stmt) (rawRevRow, error) {
		return rawRevRow{
			item: RevisionItem{
				Kind:        stmt.ColumnText(0),
				ObjectID:    stmt.ColumnText(1),
				RevisionID:  stmt.ColumnText(2),
				IsCurrent:   sqlite.ScanBool(stmt, 3),
				UpdatedSeq:  stmt.ColumnInt64(4),
				PayloadJSON: stmt.ColumnText(5),
			},
			taskID: sqlite.ScanNullText(stmt, 6),
			auxID:  sqlite.ScanNullText(stmt, 7),
		}, nil
	}

	taskCache := make(map[string]bool)
	// Count readable revisions for total (and verify cursor if present).
	var (
		total        int64
		cursorExists bool
	)
	if err := sqlite.ForEach(r.conn, selectSQL+` WHERE `+baseConds, func(stmt *sqlite3.Stmt) error {
		rw, _ := scanRev(stmt)
		ok, rErr := r.isTaskAndBaseReadable(rw.taskID, rw.auxID, taskCache)
		if rErr != nil || !ok {
			return rErr
		}
		total++
		if after != nil && rw.item.UpdatedSeq == after.UpdatedSeq && rw.item.RevisionID == after.RevisionID {
			cursorExists = true
		}
		return nil
	}, baseArgs...); err != nil {
		return nil, 0, false, err
	}
	if after != nil && !cursorExists {
		return nil, 0, false, fmt.Errorf("%w: revision cursor not found", ErrInvalidInput)
	}

	batchSize := limit + 1
	cur := after
	out := make([]RevisionItem, 0, batchSize)
	for len(out) < batchSize {
		conds := baseConds
		args := append([]any(nil), baseArgs...)
		if cur != nil {
			conds += ` AND (updated_seq < ? OR (updated_seq = ? AND ` + revCol + ` > ?))`
			args = append(args, cur.UpdatedSeq, cur.UpdatedSeq, cur.RevisionID)
		}
		args = append(args, int64(batchSize))
		batch, err := sqlite.QueryAll(r.conn, selectSQL+` WHERE `+conds+` ORDER BY updated_seq DESC, `+revCol+` ASC LIMIT ?`, scanRev, args...)
		if err != nil {
			return nil, 0, false, err
		}
		if len(batch) == 0 {
			break
		}
		for _, rw := range batch {
			ok, rErr := r.isTaskAndBaseReadable(rw.taskID, rw.auxID, taskCache)
			if rErr != nil {
				return nil, 0, false, rErr
			}
			if !ok {
				continue
			}
			out = append(out, rw.item)
			if len(out) >= batchSize {
				break
			}
		}
		if len(batch) < batchSize {
			break
		}
		last := batch[len(batch)-1].item
		cur = &RevisionCursor{UpdatedSeq: last.UpdatedSeq, RevisionID: last.RevisionID}
	}

	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, total, hasMore, nil
}
