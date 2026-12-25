package store

import (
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

// ListSessionEpisodes (Query #11): ordered by (source_watermark, episode_id)
// DESC or ASC (`Descending` toggle), enforcing the 224 KiB page byte budget,
// attaching per-episode digests in ASC watermark order and computing
// pending_uncut_count excluding suppressed observations.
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

	dir := `DESC`
	cmpOp := `<`
	if !q.Descending {
		dir = `ASC`
		cmpOp = `>`
	}

	where := `es.session_id = ? AND (e.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = e.repository_id))`
	args := []any{q.SessionID}
	if q.After != nil {
		where += fmt.Sprintf(` AND (es.source_watermark %s ? OR (es.source_watermark = ? AND es.episode_id %s ?))`, cmpOp, cmpOp)
		args = append(args, q.After.SourceWatermark, q.After.SourceWatermark, q.After.EpisodeID)
	}
	args = append(args, int64(limit+1))

	stmt, _, err := r.conn.Prepare(fmt.Sprintf(`
		SELECT e.revision_id, e.episode_id, e.is_current, e.task_id, e.workstream_id, e.repository_id, e.worktree_id,
		       e.lifecycle_status, e.boundary_status, e.source_watermark, e.semantic_watermark,
		       e.has_open_loops, e.open_loop_count, e.actionable, e.started_at_us, e.ended_at_us,
		       e.occurred_at_us, e.ingested_at_us, e.updated_seq, e.payload_json
		FROM episode_sessions es
		JOIN work_episodes e ON e.episode_id = es.episode_id AND e.is_current = 1
		WHERE %s
		ORDER BY es.source_watermark %s, es.episode_id %s
		LIMIT ?
	`, where, dir, dir))
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, args); err != nil {
		return nil, err
	}

	var candidates []WorkEpisode
	for stmt.Step() {
		candidates = append(candidates, scanWorkEpisode(stmt))
	}
	if err := stmt.Err(); err != nil {
		return nil, err
	}

	hasMore := len(candidates) > limit
	if hasMore {
		candidates = candidates[:limit]
	}

	items := make([]SessionEpisodeCard, 0, len(candidates))
	pageBytes := 0
	for i, ep := range candidates {
		digests, err := r.listEpisodeDigests(ep.EpisodeID)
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
		legacyDigests, err = r.listLegacySourceDigests(q.SourceInstanceID, q.Descending)
		if err != nil {
			return nil, err
		}
	}

	// Pending uncut source records above max episode watermark for this session, excluding suppressed records.
	maxWM, err := querySingleInt64(r.conn, `SELECT COALESCE(MAX(source_watermark), 0) FROM episode_sessions WHERE session_id = ?`, q.SessionID)
	if err != nil {
		return nil, err
	}
	pendingUncut, err := querySingleInt64(r.conn, `
		SELECT COUNT(*) FROM source_records sr
		WHERE sr.source_session_ref = ?
		  AND sr.source_sequence > ?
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
	stmt, _, err := r.conn.Prepare(`
		SELECT semantic_digest_id, episode_id, source_instance_id, status, trigger_kind,
		       from_watermark, to_watermark, repository_id, worktree_id, task_id,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM semantic_digests
		WHERE episode_id = ?
		ORDER BY from_watermark ASC, to_watermark ASC, semantic_digest_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, episodeID)
	out := make([]SemanticDigest, 0)
	for stmt.Step() {
		out = append(out, scanSemanticDigest(stmt))
	}
	return out, stmt.Err()
}

func (r *ReadTx) listLegacySourceDigests(sourceInstanceID string, descending bool) ([]SemanticDigest, error) {
	dir := `DESC`
	if !descending {
		dir = `ASC`
	}
	stmt, _, err := r.conn.Prepare(fmt.Sprintf(`
		SELECT semantic_digest_id, episode_id, source_instance_id, status, trigger_kind,
		       from_watermark, to_watermark, repository_id, worktree_id, task_id,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM semantic_digests
		WHERE source_instance_id = ? AND episode_id IS NULL
		ORDER BY from_watermark %s, semantic_digest_id %s
	`, dir, dir))
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, sourceInstanceID)
	out := make([]SemanticDigest, 0)
	for stmt.Step() {
		out = append(out, scanSemanticDigest(stmt))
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
