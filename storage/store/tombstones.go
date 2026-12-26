package store

import (
	"encoding/json"
	"sort"

	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"github.com/ncruces/go-sqlite3"
)

type DeletionAdmissionKind string

const (
	DeletionAdmitAllow              DeletionAdmissionKind = "allow"
	DeletionAdmitBlockedDeleted     DeletionAdmissionKind = "blocked_deleted"
	DeletionAdmitBlockedSuppressed  DeletionAdmissionKind = "blocked_suppressed"
	DeletionAdmitHistoricalConflict DeletionAdmissionKind = "historical_conflict"
)

type DeletionAdmissionResult struct {
	Kind                   DeletionAdmissionKind
	MatchedDeletion        *ObjectDeletion
	MatchedSuppressionHash string
}

// ClassifyDeletionAdmission checks object_deletions (4-hash anti-resurrection guards) and suppression_hashes (shared GOV-B1 helper).
func ClassifyDeletionAdmission(
	r Reader,
	targetKind, targetID string,
	guards model.ObjectDeletionGuards,
	cohortHashes []string,
) (DeletionAdmissionResult, error) {
	if r == nil || r.Conn() == nil {
		return DeletionAdmissionResult{Kind: DeletionAdmitAllow}, nil
	}
	conn := r.Conn()
	if targetKind != "" && targetID != "" {
		del, err := queryOne(conn, `
			SELECT target_kind, target_id, phase, deletion_generation, purge_job_id, purge_job_audit_ref,
			       semantic_kind_hash, canonical_payload_hash, scope_identity_hash, source_derivation_guard_hash,
			       exact_revision_ids_json, recorded_at_us, updated_seq, payload_json
			FROM object_deletions WHERE target_kind = ? AND target_id = ?`,
			scanObjectDeletion, targetKind, targetID)
		if err == nil {
			return DeletionAdmissionResult{Kind: DeletionAdmitBlockedDeleted, MatchedDeletion: &del}, nil
		}
		if err != ErrNotFound {
			return DeletionAdmissionResult{}, err
		}
	}
	if len(cohortHashes) > 0 {
		unique := uniqueStrings(cohortHashes)
		for _, h := range unique {
			found, err := querySingleInt64(conn, `SELECT COUNT(*) FROM suppression_hashes WHERE ref_hash = ?`, h)
			if err != nil {
				return DeletionAdmissionResult{}, err
			}
			if found > 0 {
				return DeletionAdmissionResult{Kind: DeletionAdmitBlockedSuppressed, MatchedSuppressionHash: h}, nil
			}
		}
	}
	if guards.SemanticKindHash != "" && guards.CanonicalPayloadHash != "" && guards.ScopeIdentityHash != "" {
		dels, err := queryAll(conn, `
			SELECT target_kind, target_id, phase, deletion_generation, purge_job_id, purge_job_audit_ref,
			       semantic_kind_hash, canonical_payload_hash, scope_identity_hash, source_derivation_guard_hash,
			       exact_revision_ids_json, recorded_at_us, updated_seq, payload_json
			FROM object_deletions
			WHERE semantic_kind_hash = ? AND canonical_payload_hash = ? AND scope_identity_hash = ?
			ORDER BY deletion_generation ASC`,
			scanObjectDeletion, guards.SemanticKindHash, guards.CanonicalPayloadHash, guards.ScopeIdentityHash)
		if err != nil {
			return DeletionAdmissionResult{}, err
		}
		for i := range dels {
			if guards.SourceDerivationGuardHash != "" && dels[i].SourceDerivationGuardHash == guards.SourceDerivationGuardHash {
				return DeletionAdmissionResult{Kind: DeletionAdmitBlockedDeleted, MatchedDeletion: &dels[i]}, nil
			}
		}
		if len(dels) > 0 {
			return DeletionAdmissionResult{Kind: DeletionAdmitHistoricalConflict, MatchedDeletion: &dels[0]}, nil
		}
	}
	return DeletionAdmissionResult{Kind: DeletionAdmitAllow}, nil
}

func scanObjectDeletion(stmt *sqlite3.Stmt) (ObjectDeletion, error) {
	return ObjectDeletion{
		TargetKind:                stmt.ColumnText(0),
		TargetID:                  stmt.ColumnText(1),
		Phase:                     stmt.ColumnText(2),
		DeletionGeneration:        stmt.ColumnInt64(3),
		PurgeJobID:                stmt.ColumnText(4),
		PurgeJobAuditRef:          sqlite.ScanNullText(stmt, 5),
		SemanticKindHash:          stmt.ColumnText(6),
		CanonicalPayloadHash:      stmt.ColumnText(7),
		ScopeIdentityHash:         stmt.ColumnText(8),
		SourceDerivationGuardHash: stmt.ColumnText(9),
		ExactRevisionIDsJSON:      stmt.ColumnText(10),
		RecordedAtUS:              stmt.ColumnInt64(11),
		UpdatedSeq:                stmt.ColumnInt64(12),
		PayloadJSON:               stmt.ColumnText(13),
	}, nil
}

func (r *ReadTx) ListObjectDeletions() ([]ObjectDeletion, error) {
	return listObjectDeletionsConn(r.conn)
}

func (r *ReadTx) ListScopePurges() ([]ScopePurge, error) {
	return listScopePurgesConn(r.conn)
}

func (r *ReadTx) ListSuppressionHashes() ([]SuppressionHash, error) {
	return listSuppressionHashesConn(r.conn)
}

func (r *ReadTx) IsRepositoryPurged(repositoryID string) (bool, error) {
	n, err := querySingleInt64(r.conn, `SELECT COUNT(*) FROM scope_purges WHERE repository_id = ?`, repositoryID)
	return n > 0, err
}

func listObjectDeletionsConn(conn *sqlite3.Conn) ([]ObjectDeletion, error) {
	return queryAll(conn, `
		SELECT target_kind, target_id, phase, deletion_generation, purge_job_id, purge_job_audit_ref,
		       semantic_kind_hash, canonical_payload_hash, scope_identity_hash, source_derivation_guard_hash,
		       exact_revision_ids_json, recorded_at_us, updated_seq, payload_json
		FROM object_deletions
		ORDER BY deletion_generation ASC
	`, scanObjectDeletion)
}

func listScopePurgesConn(conn *sqlite3.Conn) ([]ScopePurge, error) {
	return queryAll(conn, `
		SELECT repository_id, repository_revision, stage, confirmation_frontier,
		       deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
		       recorded_at_us, updated_seq, payload_json
		FROM scope_purges
		ORDER BY deletion_generation ASC
	`, func(stmt *sqlite3.Stmt) (ScopePurge, error) {
		return ScopePurge{
			RepositoryID:         stmt.ColumnText(0),
			RepositoryRevision:   stmt.ColumnInt64(1),
			Stage:                stmt.ColumnText(2),
			ConfirmationFrontier: stmt.ColumnInt64(3),
			DeletionGeneration:   stmt.ColumnInt64(4),
			NextOrdinal:          stmt.ColumnInt64(5),
			PurgeJobID:           stmt.ColumnText(6),
			TerminalAuditRef:     sqlite.ScanNullText(stmt, 7),
			RecordedAtUS:         stmt.ColumnInt64(8),
			UpdatedSeq:           stmt.ColumnInt64(9),
			PayloadJSON:          stmt.ColumnText(10),
		}, nil
	})
}

func listSuppressionHashesConn(conn *sqlite3.Conn) ([]SuppressionHash, error) {
	return queryAll(conn, `SELECT ref_hash, target_kind, target_id FROM suppression_hashes ORDER BY ref_hash ASC`,
		func(stmt *sqlite3.Stmt) (SuppressionHash, error) {
			return SuppressionHash{
				RefHash:    stmt.ColumnText(0),
				TargetKind: stmt.ColumnText(1),
				TargetID:   stmt.ColumnText(2),
			}, nil
		})
}

func deleteSearchDocsConnWhere(conn *sqlite3.Conn, whereSQL string, args []any) (int, error) {
	type pair struct {
		rowID int64
		docID string
	}
	pairs, err := sqlite.QueryAll(conn, `SELECT rowid, doc_id FROM search_docs WHERE `+whereSQL,
		func(stmt *sqlite3.Stmt) (pair, error) { return pair{stmt.ColumnInt64(0), stmt.ColumnText(1)}, nil }, args...)
	if err != nil || len(pairs) == 0 {
		return 0, err
	}
	for _, p := range pairs {
		if err := sqlite.Exec(conn, `DELETE FROM search_fts WHERE rowid = ?`, p.rowID); err != nil {
			return 0, err
		}
		if err := sqlite.Exec(conn, `DELETE FROM search_docs WHERE doc_id = ?`, p.docID); err != nil {
			return 0, err
		}
	}
	return len(pairs), nil
}

func queryStringColumn(conn *sqlite3.Conn, q string, args ...any) ([]string, error) {
	out := make([]string, 0)
	err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
		if stmt.ColumnType(0) != sqlite3.NULL {
			out = append(out, stmt.ColumnText(0))
		}
		return nil
	}, args...)
	return out, err
}

func queryStringPairs(conn *sqlite3.Conn, q string, args ...any) ([]string, []string, error) {
	var c0, c1 []string
	err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
		if stmt.ColumnType(0) != sqlite3.NULL {
			c0 = append(c0, stmt.ColumnText(0))
		}
		if stmt.ColumnType(1) != sqlite3.NULL {
			c1 = append(c1, stmt.ColumnText(1))
		}
		return nil
	}, args...)
	return c0, c1, err
}

func queryStringTriples(conn *sqlite3.Conn, q string, args ...any) ([]string, []string, []string, error) {
	var c0, c1, c2 []string
	err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
		if stmt.ColumnType(0) != sqlite3.NULL {
			c0 = append(c0, stmt.ColumnText(0))
		}
		if stmt.ColumnType(1) != sqlite3.NULL {
			c1 = append(c1, stmt.ColumnText(1))
		}
		if stmt.ColumnType(2) != sqlite3.NULL {
			c2 = append(c2, stmt.ColumnText(2))
		}
		return nil
	}, args...)
	return c0, c1, c2, err
}

func forEachChunk(ids []string, chunkSize int, fn func(chunk []string) error) error {
	if len(ids) == 0 {
		return nil
	}
	if chunkSize <= 0 {
		chunkSize = 256
	}
	for start := 0; start < len(ids); start += chunkSize {
		end := min(start+chunkSize, len(ids))
		if err := fn(ids[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func appendScopedColumnBy(conn *sqlite3.Conn, repoID, table, selectCol, filterCol string, ids []string, dst *[]string) error {
	return forEachChunk(ids, 256, func(chunk []string) error {
		args := append([]any{repoID}, stringsToAny(chunk)...)
		rows, err := queryStringColumn(conn, `
			SELECT DISTINCT `+selectCol+` FROM `+table+`
			WHERE (repository_id IS NULL OR repository_id = ?) AND `+filterCol+` IN (`+sqlite.Placeholders(len(chunk))+`)
		`, args...)
		if err != nil {
			return err
		}
		*dst = append(*dst, rows...)
		return nil
	})
}

func appendPairsBy(conn *sqlite3.Conn, table, col0, col1, filterCol string, ids []string, dst0, dst1 *[]string) error {
	return forEachChunk(ids, 256, func(chunk []string) error {
		c0, c1, err := queryStringPairs(conn, `
			SELECT `+col0+`, `+col1+` FROM `+table+`
			WHERE `+filterCol+` IN (`+sqlite.Placeholders(len(chunk))+`)
		`, stringsToAny(chunk)...)
		if err != nil {
			return err
		}
		*dst0 = append(*dst0, c0...)
		*dst1 = append(*dst1, c1...)
		return nil
	})
}

func appendScopedPairsBy(conn *sqlite3.Conn, repoID, table, col0, col1, filterCol string, ids []string, dst0, dst1 *[]string) error {
	return forEachChunk(ids, 256, func(chunk []string) error {
		args := append([]any{repoID}, stringsToAny(chunk)...)
		c0, c1, err := queryStringPairs(conn, `
			SELECT `+col0+`, `+col1+` FROM `+table+`
			WHERE (repository_id IS NULL OR repository_id = ?) AND `+filterCol+` IN (`+sqlite.Placeholders(len(chunk))+`)
		`, args...)
		if err != nil {
			return err
		}
		*dst0 = append(*dst0, c0...)
		*dst1 = append(*dst1, c1...)
		return nil
	})
}

func deleteByIn(conn *sqlite3.Conn, table, col string, ids []string) error {
	return forEachChunk(ids, 256, func(chunk []string) error {
		return execSQL(conn, `DELETE FROM `+table+` WHERE `+col+` IN (`+sqlite.Placeholders(len(chunk))+`)`, stringsToAny(chunk)...)
	})
}

func filterAbsentIDs(conn *sqlite3.Conn, table, col string, ids []string) ([]string, error) {
	ids = uniqueStrings(ids)
	if len(ids) == 0 {
		return nil, nil
	}
	present := make(map[string]struct{})
	if err := forEachChunk(ids, 256, func(chunk []string) error {
		rows, err := queryStringColumn(conn, `
			SELECT DISTINCT `+col+` FROM `+table+`
			WHERE `+col+` IN (`+sqlite.Placeholders(len(chunk))+`)
		`, stringsToAny(chunk)...)
		if err != nil {
			return err
		}
		for _, r := range rows {
			present[r] = struct{}{}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := present[id]; !ok {
			out = append(out, id)
		}
	}
	return out, nil
}

func deleteOwnedSupportContracts(conn *sqlite3.Conn, successors, explicitRefs []string) ([]string, error) {
	var contractIDs []string
	if err := forEachChunk(successors, 256, func(chunk []string) error {
		rows, err := queryStringColumn(conn, `
			SELECT support_contract_revision_id FROM support_contracts
			WHERE successor_ref IN (`+sqlite.Placeholders(len(chunk))+`)
		`, stringsToAny(chunk)...)
		if err != nil {
			return err
		}
		contractIDs = append(contractIDs, rows...)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := forEachChunk(explicitRefs, 256, func(chunk []string) error {
		rows, err := queryStringColumn(conn, `
			SELECT support_contract_revision_id FROM support_contracts
			WHERE support_contract_revision_id IN (`+sqlite.Placeholders(len(chunk))+`)
		`, stringsToAny(chunk)...)
		if err != nil {
			return err
		}
		contractIDs = append(contractIDs, rows...)
		return nil
	}); err != nil {
		return nil, err
	}
	contractIDs = uniqueStrings(contractIDs)
	if err := deleteByIn(conn, "support_contracts", "support_contract_revision_id", contractIDs); err != nil {
		return nil, err
	}
	return contractIDs, nil
}

func deleteRelationsByIDs(conn *sqlite3.Conn, ids []string) error {
	return forEachChunk(ids, 256, func(chunk []string) error {
		ph := sqlite.Placeholders(len(chunk))
		args := append(stringsToAny(chunk), stringsToAny(chunk)...)
		return execSQL(conn, `DELETE FROM relations WHERE source_id IN (`+ph+`) OR target_id IN (`+ph+`)`, args...)
	})
}

func deleteSearchDocsByIDs(conn *sqlite3.Conn, ids []string) (int, error) {
	deleted := 0
	err := forEachChunk(ids, 100, func(chunk []string) error {
		ph := sqlite.Placeholders(len(chunk))
		cArgs := stringsToAny(chunk)
		args := make([]any, 0, len(cArgs)*3)
		args = append(args, cArgs...)
		args = append(args, cArgs...)
		args = append(args, cArgs...)
		n, err := deleteSearchDocsConnWhere(conn,
			`doc_id IN (`+ph+`) OR candidate_id IN (`+ph+`) OR source_ref IN (`+ph+`)`,
			args,
		)
		deleted += n
		return err
	})
	return deleted, err
}

func stringsToAny(xs []string) []any {
	out := make([]any, len(xs))
	for i, s := range xs {
		out[i] = s
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func uniqueStrings(xs []string) []string {
	if len(xs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(xs))
	out := make([]string, 0, len(xs))
	for _, s := range xs {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func concatSlices(groups ...[]string) []string {
	total := 0
	for _, g := range groups {
		total += len(g)
	}
	out := make([]string, 0, total)
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

func toStringSet(xs []string) map[string]struct{} {
	out := make(map[string]struct{}, len(xs))
	for _, s := range xs {
		if s != "" {
			out[s] = struct{}{}
		}
	}
	return out
}

type taskScopeMembershipPayload struct {
	RepositoryInstanceID *string  `json:"repository_instance_id"`
	RepositoryID         *string  `json:"repository_id"`
	WorktreeInstanceID   *string  `json:"worktree_instance_id"`
	WorktreeInstanceIDs  []string `json:"worktree_instance_ids"`
	WorktreeID           *string  `json:"worktree_id"`
	WorktreeIDs          []string `json:"worktree_ids"`
}

func (m taskScopeMembershipPayload) repoIDs() []string {
	var out []string
	if m.RepositoryInstanceID != nil && *m.RepositoryInstanceID != "" {
		out = append(out, *m.RepositoryInstanceID)
	}
	if m.RepositoryID != nil && *m.RepositoryID != "" {
		out = append(out, *m.RepositoryID)
	}
	return out
}

func (m taskScopeMembershipPayload) worktreeIDs() []string {
	var out []string
	if m.WorktreeInstanceID != nil && *m.WorktreeInstanceID != "" {
		out = append(out, *m.WorktreeInstanceID)
	}
	if m.WorktreeID != nil && *m.WorktreeID != "" {
		out = append(out, *m.WorktreeID)
	}
	for _, id := range m.WorktreeInstanceIDs {
		if id != "" {
			out = append(out, id)
		}
	}
	for _, id := range m.WorktreeIDs {
		if id != "" {
			out = append(out, id)
		}
	}
	return out
}

type taskTopLevelScopePayload struct {
	RepositoryInstanceID string `json:"repository_instance_id"`
	RepositoryID         string `json:"repository_id"`
	WorktreeInstanceID   string `json:"worktree_instance_id"`
	WorktreeID           string `json:"worktree_id"`
}

type taskScopePayload struct {
	taskScopeMembershipPayload
	Scope            *taskTopLevelScopePayload    `json:"scope"`
	ScopeMemberships []taskScopeMembershipPayload `json:"scope_memberships"`
}

func (p taskScopePayload) topLevelRepoIDs() []string {
	out := p.taskScopeMembershipPayload.repoIDs()
	if p.Scope != nil {
		if p.Scope.RepositoryInstanceID != "" {
			out = append(out, p.Scope.RepositoryInstanceID)
		}
		if p.Scope.RepositoryID != "" {
			out = append(out, p.Scope.RepositoryID)
		}
	}
	return out
}

func (p taskScopePayload) topLevelWorktreeIDs() []string {
	out := p.taskScopeMembershipPayload.worktreeIDs()
	if p.Scope != nil {
		if p.Scope.WorktreeInstanceID != "" {
			out = append(out, p.Scope.WorktreeInstanceID)
		}
		if p.Scope.WorktreeID != "" {
			out = append(out, p.Scope.WorktreeID)
		}
	}
	return out
}

type RepoTaskClosure struct {
	Worktrees       map[string]struct{}
	Tasks           map[string]struct{}
	CrossScopeTasks map[string]struct{}
}

func CollectRepoTaskClosure(rx *ReadTx, repoStr string) (*RepoTaskClosure, error) {
	conn := rx.Conn()
	wtList, err := queryStringColumn(conn, `SELECT DISTINCT worktree_id FROM worktrees WHERE repository_id = ?`, repoStr)
	if err != nil {
		return nil, err
	}
	repoWorktrees := toStringSet(wtList)
	repoTasks := make(map[string]struct{})
	addTask := func(id string) {
		if id != "" {
			repoTasks[id] = struct{}{}
		}
	}

	directTasks, err := queryStringColumn(conn, `
		SELECT DISTINCT task_id FROM work_episodes
		 WHERE repository_id = ?
		    OR ((repository_id IS NULL OR repository_id = ?)
		        AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		    OR workstream_id IN (
		        SELECT workstream_id FROM work_episodes
		        WHERE boundary_status = 'workstream'
		          AND (repository_id = ?
		               OR ((repository_id IS NULL OR repository_id = ?)
		                   AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		    )
		UNION
		SELECT DISTINCT primary_task_id FROM work_bindings
		 WHERE primary_task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		        OR primary_workstream_id IN (
		            SELECT workstream_id FROM work_episodes
		            WHERE boundary_status = 'workstream'
		              AND (repository_id = ?
		                   OR ((repository_id IS NULL OR repository_id = ?)
		                       AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		        ))
		UNION
		SELECT DISTINCT task_id FROM atoms
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT task_id FROM proposals
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT task_id FROM source_records
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT task_id FROM semantic_digests
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT e.task_id
		FROM work_episodes e
		JOIN episode_sessions es ON es.episode_id = e.episode_id
		JOIN sessions s ON s.session_id = es.session_id
		WHERE s.resolved_repository_id = ?
		   OR s.prospective_repository_id = ?
		   OR s.resolved_worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)
		   OR s.prospective_worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)
	`,
		repoStr, repoStr, repoStr, repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr, repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr, repoStr,
	)
	if err != nil {
		return nil, err
	}
	for _, tid := range directTasks {
		addTask(tid)
	}

	membershipTasks, err := collectTaskIDsByScopeMemberships(conn, repoStr, repoWorktrees)
	if err != nil {
		return nil, err
	}
	for _, tid := range membershipTasks {
		addTask(tid)
	}

	purgedList, err := queryStringColumn(conn, `SELECT DISTINCT repository_id FROM scope_purges`)
	if err != nil {
		return nil, err
	}
	purgedRepos := toStringSet(purgedList)

	crossScopeTasks := make(map[string]struct{})
	checkOtherRepo := func(tid, rid string) bool {
		if rid == "" || rid == repoStr {
			return false
		}
		if _, purged := purgedRepos[rid]; purged {
			return false
		}
		crossScopeTasks[tid] = struct{}{}
		return true
	}

	taskList := sortedKeys(repoTasks)
	if len(taskList) > 0 {
		closures, err := ResolveTaskScopeClosures(rx.Context(), rx, taskList)
		if err != nil {
			return nil, err
		}
		remaining := make([]string, 0, len(taskList))
		for _, tid := range taskList {
			matched := false
			for _, rid := range closures[tid].Repos {
				if checkOtherRepo(tid, rid) {
					matched = true
					break
				}
			}
			if !matched {
				remaining = append(remaining, tid)
			}
		}

		wtByTask := make(map[string][]string)
		allCheckWts := make(map[string]struct{})
		if err := forEachChunk(remaining, scopeBatchSize, func(chunk []string) error {
			q := `
				SELECT DISTINCT e.task_id,
				                COALESCE(s.resolved_repository_id, ''),
				                COALESCE(s.prospective_repository_id, ''),
				                COALESCE(s.resolved_worktree_id, ''),
				                COALESCE(s.prospective_worktree_id, '')
				FROM work_episodes e
				JOIN episode_sessions es ON es.episode_id = e.episode_id
				JOIN sessions s ON s.session_id = es.session_id
				WHERE e.task_id IN (` + sqlite.Placeholders(len(chunk)) + `)
			`
			return forEachRow(conn, q, func(stmt *sqlite3.Stmt) error {
				tid := stmt.ColumnText(0)
				if _, already := crossScopeTasks[tid]; already {
					return nil
				}
				if checkOtherRepo(tid, stmt.ColumnText(1)) || checkOtherRepo(tid, stmt.ColumnText(2)) {
					return nil
				}
				for _, col := range []int{3, 4} {
					if w := stmt.ColumnText(col); w != "" {
						wtByTask[tid] = append(wtByTask[tid], w)
						allCheckWts[w] = struct{}{}
					}
				}
				return nil
			}, stringsToAny(chunk)...)
		}); err != nil {
			return nil, err
		}

		if len(allCheckWts) > 0 {
			wtRepos, err := ResolveWorktreeReposBatch(rx.Context(), rx, sortedKeys(allCheckWts))
			if err != nil {
				return nil, err
			}
			for tid, wts := range wtByTask {
				if _, already := crossScopeTasks[tid]; already {
					continue
				}
				for _, w := range wts {
					matched := false
					for _, r := range wtRepos[w] {
						if checkOtherRepo(tid, r) {
							matched = true
							break
						}
					}
					if matched {
						break
					}
				}
			}
		}
	}

	return &RepoTaskClosure{
		Worktrees:       repoWorktrees,
		Tasks:           repoTasks,
		CrossScopeTasks: crossScopeTasks,
	}, nil
}

func collectTaskIDsByScopeMemberships(
	conn *sqlite3.Conn,
	repoID string,
	worktreeSet map[string]struct{},
) ([]string, error) {
	var matched []string
	err := forEachRow(conn, `SELECT task_id, payload_json FROM tasks`, func(stmt *sqlite3.Stmt) error {
		tid := stmt.ColumnText(0)
		if tid == "" {
			return nil
		}
		var tp taskScopePayload
		if json.Unmarshal([]byte(stmt.ColumnText(1)), &tp) != nil || len(tp.ScopeMemberships) == 0 {
			return nil
		}
		if scopeMembershipsMatchTarget(tp.ScopeMemberships, repoID, worktreeSet) {
			matched = append(matched, tid)
		}
		return nil
	})
	return uniqueStrings(matched), err
}

func scopeMembershipsMatchTarget(
	memberships []taskScopeMembershipPayload,
	repoID string,
	worktreeSet map[string]struct{},
) bool {
	for _, m := range memberships {
		for _, rid := range m.repoIDs() {
			if rid == repoID {
				return true
			}
		}
		for _, wid := range m.worktreeIDs() {
			if _, ok := worktreeSet[wid]; ok {
				return true
			}
		}
	}
	return false
}

func taskHasSurvivingScopeMembership(
	conn *sqlite3.Conn,
	taskID string,
	purgedRepoSet map[string]struct{},
	targetWorktreeSet map[string]struct{},
	survivingWorktreeSet map[string]struct{},
) (bool, error) {
	survived := false
	err := forEachRow(conn, `SELECT payload_json FROM tasks WHERE task_id = ?`, func(stmt *sqlite3.Stmt) error {
		if survived {
			return nil
		}
		var tp taskScopePayload
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &tp) != nil || len(tp.ScopeMemberships) == 0 {
			return nil
		}
		if scopeMembershipsHaveSurvivor(tp.ScopeMemberships, purgedRepoSet, targetWorktreeSet, survivingWorktreeSet) {
			survived = true
		}
		return nil
	}, taskID)
	return survived, err
}

func scopeMembershipsHaveSurvivor(
	memberships []taskScopeMembershipPayload,
	purgedRepoSet map[string]struct{},
	targetWorktreeSet map[string]struct{},
	survivingWorktreeSet map[string]struct{},
) bool {
	for _, m := range memberships {
		repos := m.repoIDs()
		wts := m.worktreeIDs()
		if len(repos) > 0 {
			for _, rid := range repos {
				if _, purged := purgedRepoSet[rid]; !purged {
					return true
				}
			}
			for _, wid := range wts {
				if _, live := survivingWorktreeSet[wid]; live {
					return true
				}
			}
			continue
		}
		for _, wid := range wts {
			if _, isTarget := targetWorktreeSet[wid]; !isTarget {
				return true
			}
		}
	}
	return false
}

const (
	survivingWorkstreamCond = `(w.boundary_status = 'workstream' AND (w.repository_id IS NULL OR NOT EXISTS (` +
		`SELECT 1 FROM scope_purges sp WHERE sp.repository_id = w.repository_id)))`
	survivingEpisodeCond = `(` +
		`(e.boundary_status = 'workstream' AND (e.repository_id IS NULL OR NOT EXISTS (` +
		`SELECT 1 FROM scope_purges sp WHERE sp.repository_id = e.repository_id)))` +
		` OR (e.repository_id IS NOT NULL AND NOT EXISTS (` +
		`SELECT 1 FROM scope_purges sp WHERE sp.repository_id = e.repository_id))` +
		` OR e.worktree_id IS NOT NULL` +
		` OR EXISTS (SELECT 1 FROM work_episodes w WHERE w.episode_id = e.workstream_id AND ` +
		survivingWorkstreamCond + `)` +
		` OR EXISTS (SELECT 1 FROM episode_sessions es JOIN sessions s` +
		` ON s.session_id = es.session_id WHERE es.episode_id = e.episode_id)` +
		`)`
)

func taskHasSurvivingWorkRefs(conn *sqlite3.Conn, taskID string) (bool, error) {
	remEP, err := querySingleInt64(conn, `
		SELECT COUNT(*) FROM work_episodes e
		WHERE e.task_id = ? AND `+survivingEpisodeCond, taskID)
	if err != nil || remEP > 0 {
		return remEP > 0, err
	}
	remWB, err := querySingleInt64(conn, `
		SELECT COUNT(*) FROM work_bindings wb
		WHERE wb.primary_task_id = ?
		  AND (
			(wb.repository_id IS NOT NULL AND NOT EXISTS (
				SELECT 1 FROM scope_purges sp WHERE sp.repository_id = wb.repository_id
			))
			OR wb.worktree_id IS NOT NULL
			OR (wb.primary_workstream_id IS NOT NULL AND EXISTS (
				SELECT 1 FROM work_episodes w
				WHERE w.episode_id = wb.primary_workstream_id AND `+survivingWorkstreamCond+`
			))
			OR (wb.episode_id IS NOT NULL AND EXISTS (
				SELECT 1 FROM work_episodes e
				WHERE e.episode_id = wb.episode_id AND `+survivingEpisodeCond+`
			))
		  )`, taskID)
	return remWB > 0, err
}

func collectWorkBindings(
	conn *sqlite3.Conn,
	whereSQL string,
	args []any,
	recIDs, objIDs, revIDs, taskIDs *[]string,
) error {
	return forEachRow(conn, `
		SELECT record_id, object_id, revision_id, primary_task_id
		FROM work_bindings
		WHERE `+whereSQL, func(stmt *sqlite3.Stmt) error {
		*recIDs = append(*recIDs, stmt.ColumnText(0))
		*objIDs = append(*objIDs, stmt.ColumnText(1))
		*revIDs = append(*revIDs, stmt.ColumnText(2))
		if taskIDs != nil && stmt.ColumnType(3) != sqlite3.NULL {
			*taskIDs = append(*taskIDs, stmt.ColumnText(3))
		}
		return nil
	}, args...)
}

func collectScopedWorkBindingsBy(
	conn *sqlite3.Conn,
	repoID, filterCol string,
	ids []string,
	recIDs, objIDs, revIDs, taskIDs *[]string,
) error {
	return forEachChunk(ids, 256, func(chunk []string) error {
		args := append([]any{repoID}, stringsToAny(chunk)...)
		where := `(repository_id IS NULL OR repository_id = ?) AND ` +
			filterCol + ` IN (` + sqlite.Placeholders(len(chunk)) + `)`
		return collectWorkBindings(conn, where, args, recIDs, objIDs, revIDs, taskIDs)
	})
}
