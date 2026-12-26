package store

import (
	"encoding/json"
	"fmt"

	"github.com/ncruces/go-sqlite3"
)

// SessionEpisodesMaxPageBytes is the 224 KiB (256 KiB - 32 KiB) reply byte budget
// enforced by ListSessionEpisodes (Query #11).
const SessionEpisodesMaxPageBytes = 224 * 1024

// ============================================================================
// tasks, workstreams, work_episodes, episode_sessions, attempts
// ============================================================================

func (tx *Tx) UpsertTask(t Task) error {
	if t.RevisionID == "" || t.TaskID == "" {
		return fmt.Errorf("%w: task requires revision_id and task_id", ErrInvalidInput)
	}
	seq := t.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if t.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE tasks SET is_current = 0 WHERE task_id = ? AND revision_id <> ? AND is_current = 1`,
			t.TaskID, t.RevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO tasks (
			revision_id, task_id, is_current, lifecycle, canonical_goal,
			created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(revision_id) DO UPDATE SET
			is_current     = excluded.is_current,
			lifecycle      = excluded.lifecycle,
			canonical_goal = excluded.canonical_goal,
			occurred_at_us = excluded.occurred_at_us,
			ingested_at_us = excluded.ingested_at_us,
			updated_seq    = excluded.updated_seq,
			payload_json   = excluded.payload_json
	`, t.RevisionID, t.TaskID, t.IsCurrent, t.Lifecycle, t.CanonicalGoal,
		t.CreatedAtUS, t.OccurredAtUS, t.IngestedAtUS, seq, t.PayloadJSON)
}

func (r *ReadTx) GetCurrentTask(taskID string) (*Task, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT revision_id, task_id, is_current, lifecycle, canonical_goal,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM tasks WHERE task_id = ? AND is_current = 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, taskID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	t := Task{
		RevisionID:    stmt.ColumnText(0),
		TaskID:        stmt.ColumnText(1),
		IsCurrent:     scanBool(stmt, 2),
		Lifecycle:     stmt.ColumnText(3),
		CanonicalGoal: stmt.ColumnText(4),
		CreatedAtUS:   stmt.ColumnInt64(5),
		OccurredAtUS:  stmt.ColumnInt64(6),
		IngestedAtUS:  stmt.ColumnInt64(7),
		UpdatedSeq:    stmt.ColumnInt64(8),
		PayloadJSON:   stmt.ColumnText(9),
	}
	return &t, nil
}

func (tx *Tx) UpsertWorkstream(ws Workstream) error {
	if ws.RevisionID == "" || ws.WorkstreamID == "" {
		return fmt.Errorf("%w: workstream requires revision_id and workstream_id", ErrInvalidInput)
	}
	seq := ws.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if ws.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE workstreams SET is_current = 0 WHERE workstream_id = ? AND revision_id <> ? AND is_current = 1`,
			ws.WorkstreamID, ws.RevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO workstreams (
			revision_id, workstream_id, is_current, task_id, repository_id, worktree_id,
			status, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(revision_id) DO UPDATE SET
			is_current    = excluded.is_current,
			task_id       = excluded.task_id,
			repository_id = excluded.repository_id,
			worktree_id   = excluded.worktree_id,
			status        = excluded.status,
			updated_seq   = excluded.updated_seq,
			payload_json  = excluded.payload_json
	`, ws.RevisionID, ws.WorkstreamID, ws.IsCurrent, ws.TaskID, ws.RepositoryID, ws.WorktreeID,
		ws.Status, seq, ws.PayloadJSON)
}

func (tx *Tx) UpsertWorkEpisode(ep WorkEpisode, sessionIDs ...string) error {
	if ep.RevisionID == "" || ep.EpisodeID == "" {
		return fmt.Errorf("%w: work_episode requires revision_id and episode_id", ErrInvalidInput)
	}
	seq := ep.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if ep.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE work_episodes SET is_current = 0 WHERE episode_id = ? AND revision_id <> ? AND is_current = 1`,
			ep.EpisodeID, ep.RevisionID); err != nil {
			return err
		}
	}
	if err := execSQL(tx.conn, `
		INSERT INTO work_episodes (
			revision_id, episode_id, is_current, task_id, workstream_id, repository_id, worktree_id,
			lifecycle_status, boundary_status, source_watermark, semantic_watermark,
			has_open_loops, open_loop_count, actionable, started_at_us, ended_at_us,
			occurred_at_us, ingested_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(revision_id) DO UPDATE SET
			is_current         = excluded.is_current,
			task_id            = excluded.task_id,
			workstream_id      = excluded.workstream_id,
			repository_id      = excluded.repository_id,
			worktree_id        = excluded.worktree_id,
			lifecycle_status   = excluded.lifecycle_status,
			boundary_status    = excluded.boundary_status,
			source_watermark   = excluded.source_watermark,
			semantic_watermark = excluded.semantic_watermark,
			has_open_loops     = excluded.has_open_loops,
			open_loop_count    = excluded.open_loop_count,
			actionable         = excluded.actionable,
			started_at_us      = excluded.started_at_us,
			ended_at_us        = excluded.ended_at_us,
			occurred_at_us     = excluded.occurred_at_us,
			ingested_at_us     = excluded.ingested_at_us,
			updated_seq        = excluded.updated_seq,
			payload_json       = excluded.payload_json
	`, ep.RevisionID, ep.EpisodeID, ep.IsCurrent, ep.TaskID, ep.WorkstreamID, ep.RepositoryID, ep.WorktreeID,
		ep.LifecycleStatus, ep.BoundaryStatus, ep.SourceWatermark, ep.SemanticWatermark,
		ep.HasOpenLoops, ep.OpenLoopCount, ep.Actionable, ep.StartedAtUS, ep.EndedAtUS,
		ep.OccurredAtUS, ep.IngestedAtUS, seq, ep.PayloadJSON); err != nil {
		return err
	}
	if len(sessionIDs) > 0 {
		// Replace session links for this episode_id so watermark updates stay single-row per (session, episode).
		if err := execSQL(tx.conn, `DELETE FROM episode_sessions WHERE episode_id = ?`, ep.EpisodeID); err != nil {
			return err
		}
		for _, sid := range sessionIDs {
			if sid == "" {
				continue
			}
			if err := execSQL(tx.conn, `
				INSERT OR REPLACE INTO episode_sessions (episode_id, session_id, source_watermark)
				VALUES (?, ?, ?)
			`, ep.EpisodeID, sid, ep.SourceWatermark); err != nil {
				return err
			}
		}
	}
	return nil
}

func scanWorkEpisode(stmt *sqlite3.Stmt) WorkEpisode {
	return WorkEpisode{
		RevisionID:        stmt.ColumnText(0),
		EpisodeID:         stmt.ColumnText(1),
		IsCurrent:         scanBool(stmt, 2),
		TaskID:            stmt.ColumnText(3),
		WorkstreamID:      stmt.ColumnText(4),
		RepositoryID:      scanNullText(stmt, 5),
		WorktreeID:        scanNullText(stmt, 6),
		LifecycleStatus:   stmt.ColumnText(7),
		BoundaryStatus:    stmt.ColumnText(8),
		SourceWatermark:   stmt.ColumnInt64(9),
		SemanticWatermark: stmt.ColumnInt64(10),
		HasOpenLoops:      scanBool(stmt, 11),
		OpenLoopCount:     stmt.ColumnInt64(12),
		Actionable:        scanBool(stmt, 13),
		StartedAtUS:       scanNullInt64(stmt, 14),
		EndedAtUS:         scanNullInt64(stmt, 15),
		OccurredAtUS:      stmt.ColumnInt64(16),
		IngestedAtUS:      stmt.ColumnInt64(17),
		UpdatedSeq:        stmt.ColumnInt64(18),
		PayloadJSON:       stmt.ColumnText(19),
	}
}

type SessionEpisodeCursor struct {
	SourceWatermark int64
	EpisodeID       string
}

type SessionEpisodesQuery struct {
	SessionID        string
	SourceInstanceID string
	Descending       bool // true = newest-first DESC (default), false = ASC
	After            *SessionEpisodeCursor
	Limit            int
	MaxPageBytes     int // defaults to SessionEpisodesMaxPageBytes (224 KiB)
}

type SessionEpisodeCard struct {
	Episode WorkEpisode
	Digests []SemanticDigest // per-episode digests ordered by (from_watermark ASC, to_watermark ASC, semantic_digest_id ASC)
}

type SessionEpisodesPage struct {
	Items             []SessionEpisodeCard
	LegacyDigests     []SemanticDigest
	NextCursor        *SessionEpisodeCursor
	HasMore           bool
	PendingUncutCount int64
	PageBytes         int
}

var sessionEpisodeBaseWhere = `es.session_id = ? AND e.lifecycle_status <> 'superseded'` +
	` AND ` + repoReadableCond("e.repository_id") +
	` AND ` + worktreeReadableCond("e.worktree_id") +
	` AND ` + sessionReadableCond("es.session_id") +
	` AND NOT EXISTS (` +
	`SELECT 1 FROM workstreams ws_chk WHERE ws_chk.workstream_id = e.workstream_id AND ws_chk.is_current = 1` +
	` AND (` + repoBlockedCond("ws_chk.repository_id") + ` OR ` + worktreeBlockedCond("ws_chk.worktree_id") + `))`

type episodeSuppressionPayload struct {
	SourceObservationRefs []string `json:"source_observation_refs"`
}

type digestDeltaRefs struct {
	DirectRefs []string `json:"direct_refs"`
}

type digestSuppressionPayload struct {
	EpisodeID          *string  `json:"episode_id"`
	EpisodeRevisionID  *string  `json:"episode_revision_id"`
	SelectedDirectRefs []string `json:"selected_direct_refs"`
	Application        struct {
		ProgressDelta []digestDeltaRefs `json:"progress_delta"`
		DecisionDelta []digestDeltaRefs `json:"decision_delta"`
		FailedRoutes  []digestDeltaRefs `json:"failed_routes"`
		ResolvedItems []digestDeltaRefs `json:"resolved_items"`
		OpenLoops     []digestDeltaRefs `json:"open_loops"`
		OutcomeDelta  []digestDeltaRefs `json:"outcome_delta"`
		Omissions     []digestDeltaRefs `json:"omissions"`
	} `json:"application"`
}

type sessionEpisodeSuppression struct {
	suppressedRefs    map[string]struct{} // source_observation_id, source_receipt_id, and ref_hash
	suppressedObjects map[string]struct{} // directly suppressed work_episode / semantic_digest IDs or revision IDs
}

func (s *sessionEpisodeSuppression) empty() bool {
	return s == nil || (len(s.suppressedRefs) == 0 && len(s.suppressedObjects) == 0)
}

func (s *sessionEpisodeSuppression) isRefSuppressed(ref string) bool {
	if s == nil || ref == "" {
		return false
	}
	_, ok := s.suppressedRefs[ref]
	return ok
}

func (s *sessionEpisodeSuppression) isObjectSuppressed(ids ...string) bool {
	if s == nil || len(s.suppressedObjects) == 0 {
		return false
	}
	for _, id := range ids {
		if id == "" {
			continue
		}
		if _, ok := s.suppressedObjects[id]; ok {
			return true
		}
	}
	return false
}

func (s *sessionEpisodeSuppression) isEpisodeSuppressed(ep WorkEpisode) bool {
	if ep.LifecycleStatus == "superseded" {
		return true
	}
	if s.empty() {
		return false
	}
	if s.isObjectSuppressed(
		ep.EpisodeID,
		ep.RevisionID,
		"work_episode:"+ep.RevisionID,
		"work_episode:"+ep.EpisodeID,
	) {
		return true
	}
	if ep.PayloadJSON == "" || ep.PayloadJSON == "{}" {
		return false
	}
	var payload episodeSuppressionPayload
	if err := json.Unmarshal([]byte(ep.PayloadJSON), &payload); err != nil {
		return true
	}
	for _, ref := range payload.SourceObservationRefs {
		if s.isRefSuppressed(ref) {
			return true
		}
	}
	return false
}

func (s *sessionEpisodeSuppression) isDigestSuppressed(d SemanticDigest) bool {
	if d.Status == "rejected_invalid" {
		return true
	}
	if s.empty() {
		return false
	}
	if s.isObjectSuppressed(
		d.SemanticDigestID,
		"semantic_digest:"+d.SemanticDigestID,
	) {
		return true
	}
	if d.EpisodeID != nil && s.isObjectSuppressed(*d.EpisodeID, "work_episode:"+*d.EpisodeID) {
		return true
	}
	if d.PayloadJSON == "" || d.PayloadJSON == "{}" {
		return false
	}
	var payload digestSuppressionPayload
	if err := json.Unmarshal([]byte(d.PayloadJSON), &payload); err != nil {
		return true
	}
	if payload.EpisodeID != nil && s.isObjectSuppressed(*payload.EpisodeID, "work_episode:"+*payload.EpisodeID) {
		return true
	}
	if payload.EpisodeRevisionID != nil && s.isObjectSuppressed(*payload.EpisodeRevisionID, "work_episode:"+*payload.EpisodeRevisionID) {
		return true
	}
	for _, ref := range payload.SelectedDirectRefs {
		if s.isRefSuppressed(ref) {
			return true
		}
	}
	for _, group := range [][]digestDeltaRefs{
		payload.Application.ProgressDelta,
		payload.Application.DecisionDelta,
		payload.Application.FailedRoutes,
		payload.Application.ResolvedItems,
		payload.Application.OpenLoops,
		payload.Application.OutcomeDelta,
		payload.Application.Omissions,
	} {
		for _, item := range group {
			for _, ref := range item.DirectRefs {
				if s.isRefSuppressed(ref) {
					return true
				}
			}
		}
	}
	return false
}

func (r *ReadTx) loadSessionEpisodeSuppression() (*sessionEpisodeSuppression, error) {
	stmt, _, err := r.conn.Prepare(`SELECT ref_hash, target_kind, target_id FROM suppression_hashes`)
	if err != nil {
		return nil, err
	}
	supp := &sessionEpisodeSuppression{}
	hasHashes := false
	for stmt.Step() {
		if !hasHashes {
			hasHashes = true
			supp.suppressedRefs = make(map[string]struct{})
			supp.suppressedObjects = make(map[string]struct{})
		}
		refHash := stmt.ColumnText(0)
		targetKind := stmt.ColumnText(1)
		targetID := stmt.ColumnText(2)
		if refHash != "" {
			supp.suppressedRefs[refHash] = struct{}{}
			supp.suppressedObjects[refHash] = struct{}{}
		}
		if targetID != "" && (targetKind == "work_episode" || targetKind == "semantic_digest") {
			supp.suppressedObjects[targetID] = struct{}{}
		}
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return nil, stepErr
	}
	if !hasHashes {
		return supp, nil
	}

	// Resolve every source_records observation & receipt whose suppression_ref_hash is suppressed.
	// Explicit IS NOT NULL ensures SQLite uses partial index idx_source_records_suppression.
	srStmt, _, err := r.conn.Prepare(`
		SELECT sr.source_observation_id, sr.source_receipt_id
		FROM suppression_hashes sh
		JOIN source_records sr ON sr.suppression_ref_hash = sh.ref_hash
		WHERE sr.suppression_ref_hash IS NOT NULL
	`)
	if err != nil {
		return nil, err
	}
	for srStmt.Step() {
		if obsID := srStmt.ColumnText(0); obsID != "" {
			supp.suppressedRefs[obsID] = struct{}{}
		}
		if recID := srStmt.ColumnText(1); recID != "" {
			supp.suppressedRefs[recID] = struct{}{}
		}
	}
	stepErr = srStmt.Err()
	srStmt.Close()
	if stepErr != nil {
		return nil, stepErr
	}

	// Resolve any work_episode / semantic_digest search_docs directly carrying a suppressed hash.
	// Explicit IS NOT NULL ensures SQLite uses partial index idx_search_docs_supp.
	sdStmt, _, err := r.conn.Prepare(`
		SELECT sd.doc_id, sd.candidate_id, sd.source_ref
		FROM suppression_hashes sh
		JOIN search_docs sd ON sd.suppression_ref_hash = sh.ref_hash
		WHERE sd.suppression_ref_hash IS NOT NULL
		  AND sd.object_kind IN ('work_episode', 'semantic_digest')
	`)
	if err != nil {
		return nil, err
	}
	for sdStmt.Step() {
		if docID := sdStmt.ColumnText(0); docID != "" {
			supp.suppressedObjects[docID] = struct{}{}
		}
		if candID := scanNullText(sdStmt, 1); candID != nil && *candID != "" {
			supp.suppressedObjects[*candID] = struct{}{}
		}
		if srcRef := scanNullText(sdStmt, 2); srcRef != nil && *srcRef != "" {
			supp.suppressedObjects[*srcRef] = struct{}{}
		}
	}
	stepErr = sdStmt.Err()
	sdStmt.Close()
	if stepErr != nil {
		return nil, stepErr
	}

	return supp, nil
}

// CountSessionEpisodes returns the exact count of visible work episodes for
// sessionID, using the exact same scope-purge, lifecycle, and suppression_hashes
// filters as ListSessionEpisodes so pagination totals never drift.
func (r *ReadTx) CountSessionEpisodes(sessionID string) (int64, error) {
	if sessionID == "" {
		return 0, fmt.Errorf("%w: count_session_episodes requires session_id", ErrInvalidInput)
	}
	supp, err := r.loadSessionEpisodeSuppression()
	if err != nil {
		return 0, err
	}
	if supp.empty() {
		return querySingleInt64(r.conn, `
			SELECT COUNT(*)
			FROM episode_sessions es
			JOIN work_episodes e ON e.episode_id = es.episode_id AND e.is_current = 1
			WHERE `+sessionEpisodeBaseWhere, sessionID)
	}
	stmt, _, err := r.conn.Prepare(`
		SELECT e.revision_id, e.episode_id, e.is_current, e.task_id, e.workstream_id, e.repository_id, e.worktree_id,
		       e.lifecycle_status, e.boundary_status, e.source_watermark, e.semantic_watermark,
		       e.has_open_loops, e.open_loop_count, e.actionable, e.started_at_us, e.ended_at_us,
		       e.occurred_at_us, e.ingested_at_us, e.updated_seq, e.payload_json
		FROM episode_sessions es
		JOIN work_episodes e ON e.episode_id = es.episode_id AND e.is_current = 1
		WHERE ` + sessionEpisodeBaseWhere)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	stmt.BindText(1, sessionID)
	var total int64
	for stmt.Step() {
		ep := scanWorkEpisode(stmt)
		if supp.isEpisodeSuppressed(ep) {
			continue
		}
		total++
	}
	if err := stmt.Err(); err != nil {
		return 0, err
	}
	return total, nil
}

func (r *ReadTx) collectVisibleSessionEpisodes(
	q SessionEpisodesQuery,
	supp *sessionEpisodeSuppression,
	limit int,
) ([]WorkEpisode, bool, error) {
	dir := `DESC`
	cmpOp := `<`
	if !q.Descending {
		dir = `ASC`
		cmpOp = `>`
	}

	where := sessionEpisodeBaseWhere
	args := []any{q.SessionID}
	if q.After != nil {
		where += fmt.Sprintf(` AND (es.source_watermark %s ? OR (es.source_watermark = ? AND es.episode_id %s ?))`, cmpOp, cmpOp)
		args = append(args, q.After.SourceWatermark, q.After.SourceWatermark, q.After.EpisodeID)
	}

	stmt, _, err := r.conn.Prepare(fmt.Sprintf(`
		SELECT e.revision_id, e.episode_id, e.is_current, e.task_id, e.workstream_id, e.repository_id, e.worktree_id,
		       e.lifecycle_status, e.boundary_status, e.source_watermark, e.semantic_watermark,
		       e.has_open_loops, e.open_loop_count, e.actionable, e.started_at_us, e.ended_at_us,
		       e.occurred_at_us, e.ingested_at_us, e.updated_seq, e.payload_json
		FROM episode_sessions es
		JOIN work_episodes e ON e.episode_id = es.episode_id AND e.is_current = 1
		WHERE %s
		ORDER BY es.source_watermark %s, es.episode_id %s
	`, where, dir, dir))
	if err != nil {
		return nil, false, err
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, args); err != nil {
		return nil, false, err
	}

	candidates := make([]WorkEpisode, 0, min(limit, 64))
	hasMore := false
	for stmt.Step() {
		ep := scanWorkEpisode(stmt)
		if supp.isEpisodeSuppressed(ep) {
			continue
		}
		if len(candidates) >= limit {
			hasMore = true
			break
		}
		candidates = append(candidates, ep)
	}
	if err := stmt.Err(); err != nil {
		return nil, false, err
	}
	return candidates, hasMore, nil
}

func (r *ReadTx) maxVisibleSessionEpisodeWatermark(sessionID string, supp *sessionEpisodeSuppression) (int64, error) {
	if supp.empty() {
		return querySingleInt64(r.conn, `
			SELECT COALESCE(MAX(es.source_watermark), 0)
			FROM episode_sessions es
			JOIN work_episodes e ON e.episode_id = es.episode_id AND e.is_current = 1
			WHERE `+sessionEpisodeBaseWhere, sessionID)
	}
	stmt, _, err := r.conn.Prepare(`
		SELECT e.revision_id, e.episode_id, e.is_current, e.task_id, e.workstream_id, e.repository_id, e.worktree_id,
		       e.lifecycle_status, e.boundary_status, e.source_watermark, e.semantic_watermark,
		       e.has_open_loops, e.open_loop_count, e.actionable, e.started_at_us, e.ended_at_us,
		       e.occurred_at_us, e.ingested_at_us, e.updated_seq, e.payload_json, es.source_watermark
		FROM episode_sessions es
		JOIN work_episodes e ON e.episode_id = es.episode_id AND e.is_current = 1
		WHERE ` + sessionEpisodeBaseWhere + `
		ORDER BY es.source_watermark DESC, es.episode_id DESC
	`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	stmt.BindText(1, sessionID)
	for stmt.Step() {
		ep := scanWorkEpisode(stmt)
		if supp.isEpisodeSuppressed(ep) {
			continue
		}
		return stmt.ColumnInt64(20), nil
	}
	if err := stmt.Err(); err != nil {
		return 0, err
	}
	return 0, nil
}

// ListSessionEpisodes (Query #11): ordered by (source_watermark, episode_id)
// DESC or ASC (`Descending` toggle), enforcing the 224 KiB page byte budget,
// attaching per-episode digests in ASC watermark order, excluding suppressed
// episodes/digests/legacy digests, and computing pending_uncut_count excluding
// suppressed observations.
func (r *ReadTx) ListSessionEpisodes(q SessionEpisodesQuery) (*SessionEpisodesPage, error) {
	if q.SessionID == "" {
		return nil, fmt.Errorf("%w: session_episodes requires session_id", ErrInvalidInput)
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 64
	}
	maxBytes := q.MaxPageBytes
	if maxBytes <= 0 {
		maxBytes = SessionEpisodesMaxPageBytes
	}

	if q.SourceInstanceID != "" {
		readable, err := querySingleInt64(r.conn,
			`SELECT CASE WHEN `+sourceInstanceReadableCond("?")+` THEN 1 ELSE 0 END`,
			q.SourceInstanceID, q.SourceInstanceID, q.SourceInstanceID)
		if err != nil {
			return nil, err
		}
		if readable == 0 {
			return &SessionEpisodesPage{Items: make([]SessionEpisodeCard, 0)}, nil
		}
	}

	supp, err := r.loadSessionEpisodeSuppression()
	if err != nil {
		return nil, err
	}

	candidates, hasMore, err := r.collectVisibleSessionEpisodes(q, supp, limit)
	if err != nil {
		return nil, err
	}

	items := make([]SessionEpisodeCard, 0, len(candidates))
	pageBytes := 0
	for i, ep := range candidates {
		digests, err := r.listEpisodeDigestsWithSuppression(ep.EpisodeID, supp)
		if err != nil {
			return nil, err
		}
		cardBytes := len(ep.PayloadJSON) + len(ep.EpisodeID) + len(ep.RevisionID) + 128
		for _, d := range digests {
			cardBytes += len(d.PayloadJSON) + len(d.SemanticDigestID) + 64
		}
		if i > 0 && pageBytes+cardBytes > maxBytes {
			hasMore = true
			break
		}
		pageBytes += cardBytes
		items = append(items, SessionEpisodeCard{Episode: ep, Digests: digests})
	}

	var nextCursor *SessionEpisodeCursor
	if hasMore && len(items) > 0 {
		last := items[len(items)-1].Episode
		nextCursor = &SessionEpisodeCursor{
			SourceWatermark: last.SourceWatermark,
			EpisodeID:       last.EpisodeID,
		}
	}

	// Legacy source-level digests (episode_id IS NULL) ordered by (from_watermark, semantic_digest_id) matching direction.
	var legacyDigests []SemanticDigest
	if q.SourceInstanceID != "" {
		legacyDigests, err = r.listLegacySourceDigestsWithSuppression(q.SourceInstanceID, q.Descending, supp)
		if err != nil {
			return nil, err
		}
	}

	// Pending uncut source records above max visible episode watermark for this session, excluding suppressed records.
	maxWM, err := r.maxVisibleSessionEpisodeWatermark(q.SessionID, supp)
	if err != nil {
		return nil, err
	}
	pendingUncut, err := querySingleInt64(r.conn, `
		SELECT COUNT(*) FROM source_records sr
		WHERE sr.source_session_ref = ?
		  AND sr.source_sequence > ?
		  AND `+repoReadableCond("sr.repository_id")+`
		  AND `+worktreeReadableCond("sr.worktree_id")+`
		  AND `+sessionReadableCond("sr.source_session_ref")+`
		  AND `+sourceInstanceReadableCond("sr.source_instance_id")+`
		  AND (sr.suppression_ref_hash IS NULL OR NOT EXISTS (
		      SELECT 1 FROM suppression_hashes sh WHERE sh.ref_hash = sr.suppression_ref_hash
		  ))
	`, q.SessionID, maxWM)
	if err != nil {
		return nil, err
	}

	return &SessionEpisodesPage{
		Items:             items,
		LegacyDigests:     legacyDigests,
		NextCursor:        nextCursor,
		HasMore:           hasMore,
		PendingUncutCount: pendingUncut,
		PageBytes:         pageBytes,
	}, nil
}

func (r *ReadTx) listEpisodeDigests(episodeID string) ([]SemanticDigest, error) {
	supp, err := r.loadSessionEpisodeSuppression()
	if err != nil {
		return nil, err
	}
	return r.listEpisodeDigestsWithSuppression(episodeID, supp)
}

func (r *ReadTx) listEpisodeDigestsWithSuppression(episodeID string, supp *sessionEpisodeSuppression) ([]SemanticDigest, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT semantic_digest_id, episode_id, source_instance_id, status, trigger_kind,
		       from_watermark, to_watermark, repository_id, worktree_id, task_id,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM semantic_digests d
		WHERE d.episode_id = ?
		  AND d.status <> 'rejected_invalid'
		  AND ` + repoReadableCond("d.repository_id") + `
		  AND ` + worktreeReadableCond("d.worktree_id") + `
		ORDER BY d.from_watermark ASC, d.to_watermark ASC, d.semantic_digest_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, episodeID)
	out := make([]SemanticDigest, 0)
	for stmt.Step() {
		d := scanSemanticDigest(stmt)
		if supp.isDigestSuppressed(d) {
			continue
		}
		out = append(out, d)
	}
	return out, stmt.Err()
}

func (r *ReadTx) listLegacySourceDigests(sourceInstanceID string, descending bool) ([]SemanticDigest, error) {
	supp, err := r.loadSessionEpisodeSuppression()
	if err != nil {
		return nil, err
	}
	return r.listLegacySourceDigestsWithSuppression(sourceInstanceID, descending, supp)
}

func (r *ReadTx) listLegacySourceDigestsWithSuppression(sourceInstanceID string, descending bool, supp *sessionEpisodeSuppression) ([]SemanticDigest, error) {
	dir := `DESC`
	if !descending {
		dir = `ASC`
	}
	stmt, _, err := r.conn.Prepare(fmt.Sprintf(`
		SELECT semantic_digest_id, episode_id, source_instance_id, status, trigger_kind,
		       from_watermark, to_watermark, repository_id, worktree_id, task_id,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM semantic_digests d
		WHERE d.source_instance_id = ? AND d.episode_id IS NULL
		  AND d.status <> 'rejected_invalid'
		  AND ` + repoReadableCond("d.repository_id") + `
		  AND ` + worktreeReadableCond("d.worktree_id") + `
		  AND ` + sourceInstanceReadableCond("d.source_instance_id") + `
		ORDER BY d.from_watermark %s, d.semantic_digest_id %s
	`, dir, dir))
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, sourceInstanceID)
	out := make([]SemanticDigest, 0)
	for stmt.Step() {
		d := scanSemanticDigest(stmt)
		if supp.isDigestSuppressed(d) {
			continue
		}
		out = append(out, d)
	}
	return out, stmt.Err()
}

// ============================================================================
// work_attempts, work_checkpoints, work_artifacts, result_evidence, work_bindings, recovery_bundles
// ============================================================================

func (tx *Tx) UpsertWorkAttempt(a WorkAttempt) error {
	if a.RevisionID == "" || a.AttemptID == "" {
		return fmt.Errorf("%w: work_attempt requires revision_id and attempt_id", ErrInvalidInput)
	}
	seq := a.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if a.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE work_attempts SET is_current = 0 WHERE attempt_id = ? AND revision_id <> ? AND is_current = 1`,
			a.AttemptID, a.RevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO work_attempts (
			revision_id, attempt_id, is_current, task_id, workstream_id, episode_id,
			repository_id, worktree_id, resumes_from_attempt_id, lifecycle_status,
			actionable, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(revision_id) DO UPDATE SET
			is_current              = excluded.is_current,
			episode_id              = excluded.episode_id,
			resumes_from_attempt_id = excluded.resumes_from_attempt_id,
			lifecycle_status        = excluded.lifecycle_status,
			actionable              = excluded.actionable,
			updated_seq             = excluded.updated_seq,
			payload_json            = excluded.payload_json
	`, a.RevisionID, a.AttemptID, a.IsCurrent, a.TaskID, a.WorkstreamID, a.EpisodeID,
		a.RepositoryID, a.WorktreeID, a.ResumesFromAttemptID, a.LifecycleStatus,
		a.Actionable, seq, a.PayloadJSON)
}

func (tx *Tx) UpsertWorkCheckpoint(cp WorkCheckpoint) error {
	if cp.CheckpointKey == "" || cp.EpisodeRevisionID == "" {
		return fmt.Errorf("%w: work_checkpoint requires checkpoint_key and episode_revision_id", ErrInvalidInput)
	}
	seq := cp.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO work_checkpoints (checkpoint_key, episode_revision_id, updated_seq, payload_json)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(checkpoint_key) DO UPDATE SET
			episode_revision_id = excluded.episode_revision_id,
			updated_seq         = excluded.updated_seq,
			payload_json        = excluded.payload_json
	`, cp.CheckpointKey, cp.EpisodeRevisionID, seq, cp.PayloadJSON)
}

func (r *ReadTx) ListWorkCheckpointsByEpisode(episodeRevisionID string, limit int) ([]WorkCheckpoint, error) {
	if limit <= 0 {
		limit = 256
	}
	stmt, _, err := r.conn.Prepare(`
		SELECT checkpoint_key, episode_revision_id, updated_seq, payload_json
		FROM work_checkpoints
		WHERE episode_revision_id = ?
		ORDER BY updated_seq DESC, checkpoint_key DESC
		LIMIT ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, episodeRevisionID)
	stmt.BindInt64(2, int64(limit))
	out := make([]WorkCheckpoint, 0)
	for stmt.Step() {
		out = append(out, WorkCheckpoint{
			CheckpointKey:     stmt.ColumnText(0),
			EpisodeRevisionID: stmt.ColumnText(1),
			UpdatedSeq:        stmt.ColumnInt64(2),
			PayloadJSON:       stmt.ColumnText(3),
		})
	}
	return out, stmt.Err()
}

func (tx *Tx) UpsertWorkArtifact(art WorkArtifact) error {
	if art.RevisionID == "" || art.WorkArtifactID == "" {
		return fmt.Errorf("%w: work_artifact requires revision_id and work_artifact_id", ErrInvalidInput)
	}
	seq := art.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if art.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE work_artifacts SET is_current = 0 WHERE work_artifact_id = ? AND revision_id <> ? AND is_current = 1`,
			art.WorkArtifactID, art.RevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO work_artifacts (
			revision_id, work_artifact_id, is_current, payload_status, content_blob_ref,
			repository_id, worktree_id, task_id, created_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(revision_id) DO UPDATE SET
			is_current       = excluded.is_current,
			payload_status   = excluded.payload_status,
			content_blob_ref = excluded.content_blob_ref,
			updated_seq      = excluded.updated_seq,
			payload_json     = excluded.payload_json
	`, art.RevisionID, art.WorkArtifactID, art.IsCurrent, art.PayloadStatus, art.ContentBlobRef,
		art.RepositoryID, art.WorktreeID, art.TaskID, art.CreatedAtUS, seq, art.PayloadJSON)
}

func (tx *Tx) UpsertResultEvidence(res ResultEvidence) error {
	if res.RevisionID == "" || res.ResultEvidenceID == "" {
		return fmt.Errorf("%w: result_evidence requires revision_id and result_evidence_id", ErrInvalidInput)
	}
	seq := res.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if res.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE result_evidence SET is_current = 0 WHERE result_evidence_id = ? AND revision_id <> ? AND is_current = 1`,
			res.ResultEvidenceID, res.RevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO result_evidence (
			revision_id, result_evidence_id, is_current, attempt_id, completeness,
			created_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(revision_id) DO UPDATE SET
			is_current   = excluded.is_current,
			completeness = excluded.completeness,
			updated_seq  = excluded.updated_seq,
			payload_json = excluded.payload_json
	`, res.RevisionID, res.ResultEvidenceID, res.IsCurrent, res.AttemptID, res.Completeness,
		res.CreatedAtUS, seq, res.PayloadJSON)
}

func (tx *Tx) UpsertWorkBinding(wb WorkBinding) error {
	if wb.RecordID == "" || wb.RecordKind == "" || wb.ObjectID == "" {
		return fmt.Errorf("%w: work_binding requires record_id, record_kind, object_id", ErrInvalidInput)
	}
	if wb.Generation <= 0 {
		wb.Generation = 1
	}
	seq := wb.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if wb.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE work_bindings SET is_current = 0 WHERE record_kind = ? AND object_id = ? AND record_id <> ? AND is_current = 1`,
			wb.RecordKind, wb.ObjectID, wb.RecordID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO work_bindings (
			record_id, record_kind, object_id, revision_id, generation, predecessor_record_id,
			is_current, primary_task_id, primary_workstream_id, episode_id,
			repository_id, worktree_id, resolution_state, recorded_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(record_id) DO UPDATE SET
			is_current            = excluded.is_current,
			generation            = excluded.generation,
			primary_task_id       = excluded.primary_task_id,
			primary_workstream_id = excluded.primary_workstream_id,
			episode_id            = excluded.episode_id,
			repository_id         = excluded.repository_id,
			worktree_id           = excluded.worktree_id,
			resolution_state      = excluded.resolution_state,
			updated_seq           = excluded.updated_seq,
			payload_json          = excluded.payload_json
	`, wb.RecordID, wb.RecordKind, wb.ObjectID, wb.RevisionID, wb.Generation, wb.PredecessorRecordID,
		wb.IsCurrent, wb.PrimaryTaskID, wb.PrimaryWorkstreamID, wb.EpisodeID,
		wb.RepositoryID, wb.WorktreeID, wb.ResolutionState, wb.RecordedAtUS, seq, wb.PayloadJSON)
}

// InsertPendingRecoveryBundle removes any stale pending bundle row for the
// same request_id (with a different bundle_id) and upserts b atomically.
func (tx *Tx) InsertPendingRecoveryBundle(b RecoveryBundle) error {
	if b.BundleID == "" || b.RequestID == "" {
		return fmt.Errorf("%w: recovery_bundle requires bundle_id and request_id", ErrInvalidInput)
	}
	if err := execSQL(
		tx.conn,
		`DELETE FROM recovery_bundles WHERE request_id = ? AND status = 'pending' AND bundle_id <> ?`,
		b.RequestID, b.BundleID,
	); err != nil {
		return err
	}
	return tx.UpsertRecoveryBundle(b)
}

func (tx *Tx) UpsertRecoveryBundle(b RecoveryBundle) error {
	if b.BundleID == "" || b.RequestID == "" {
		return fmt.Errorf("%w: recovery_bundle requires bundle_id and request_id", ErrInvalidInput)
	}
	seq := b.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO recovery_bundles (
			bundle_id, request_id, repository_id, worktree_id, status,
			fence_fingerprint, created_at_us, updated_seq, metadata_json, payload_zstd
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(bundle_id) DO UPDATE SET
			status            = excluded.status,
			fence_fingerprint = excluded.fence_fingerprint,
			updated_seq       = excluded.updated_seq,
			metadata_json     = excluded.metadata_json,
			payload_zstd      = excluded.payload_zstd
	`, b.BundleID, b.RequestID, b.RepositoryID, b.WorktreeID, b.Status,
		b.FenceFingerprint, b.CreatedAtUS, seq, b.MetadataJSON, b.PayloadZstd)
}

func (r *ReadTx) GetRecoveryBundle(bundleID string) (*RecoveryBundle, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT bundle_id, request_id, repository_id, worktree_id, status,
		       fence_fingerprint, created_at_us, updated_seq, metadata_json, payload_zstd
		FROM recovery_bundles WHERE bundle_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, bundleID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	b := scanRecoveryBundle(stmt)
	return &b, nil
}

func (r *ReadTx) GetRecoveryBundleByRequest(requestID string) (*RecoveryBundle, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT bundle_id, request_id, repository_id, worktree_id, status,
		       fence_fingerprint, created_at_us, updated_seq, metadata_json, payload_zstd
		FROM recovery_bundles WHERE request_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, requestID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	b := scanRecoveryBundle(stmt)
	return &b, nil
}

// ReconcilePendingRecoveryBundles transitions all pending recovery_bundles to
// 'timed_out' on daemon startup and returns the count updated.
func (tx *Tx) ReconcilePendingRecoveryBundles() (int, error) {
	if err := execSQL(tx.conn, `
		UPDATE recovery_bundles SET status = 'timed_out', updated_seq = ? WHERE status = 'pending'
	`, tx.seq); err != nil {
		return 0, err
	}
	return int(tx.conn.Changes()), nil
}

func scanRecoveryBundle(stmt *sqlite3.Stmt) RecoveryBundle {
	return RecoveryBundle{
		BundleID:         stmt.ColumnText(0),
		RequestID:        stmt.ColumnText(1),
		RepositoryID:     stmt.ColumnText(2),
		WorktreeID:       stmt.ColumnText(3),
		Status:           stmt.ColumnText(4),
		FenceFingerprint: scanNullText(stmt, 5),
		CreatedAtUS:      stmt.ColumnInt64(6),
		UpdatedSeq:       stmt.ColumnInt64(7),
		MetadataJSON:     stmt.ColumnText(8),
		PayloadZstd:      scanNullBlob(stmt, 9),
	}
}
