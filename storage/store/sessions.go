package store

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"evertrace/storage/sqlite"
	"github.com/ncruces/go-sqlite3"
)

func ComputeSessionUpdatedAtUS(startedAtUS, endedAtUS *int64, fileMtimeUS int64) int64 {
	var hasMax bool
	var best int64
	if endedAtUS != nil {
		best = *endedAtUS
		hasMax = true
	}
	if fileMtimeUS > 0 {
		if !hasMax || fileMtimeUS > best {
			best = fileMtimeUS
			hasMax = true
		}
	}
	if hasMax {
		return best
	}
	if startedAtUS != nil {
		return *startedAtUS
	}
	return 0
}

func (tx *Tx) UpsertSession(s Session) error {
	if s.SourceKey == "" || s.SessionID == "" {
		return fmt.Errorf("%w: session requires source_key and session_id", ErrInvalidInput)
	}
	seq := s.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	updatedAt := s.UpdatedAtUS
	if updatedAt == 0 {
		updatedAt = ComputeSessionUpdatedAtUS(s.StartedAtUS, s.EndedAtUS, s.FileMtimeUS)
	}
	return execSQL(tx.conn, `
		INSERT INTO sessions (
			source_key, session_id, source_instance_id, revision, source_path, source_format,
			source_revision, source_fingerprint, host, model_profile, title,
			is_subagent, source_missing, metadata_state, body_state, access_decision,
			workspace_resolution_kind, workspace_hint, resolved_repository_id, resolved_worktree_id,
			prospective_repository_id, prospective_worktree_id, prospective_origin_closed,
			file_size, file_mtime_us, started_at_us, ended_at_us, updated_at_us, updated_seq, metadata_json
		) VALUES (
			?, ?, ?, ?, ?, ?,
			?, ?, ?, ?, ?,
			?, ?, ?, ?, ?,
			?, ?, ?, ?,
			?, ?, ?,
			?, ?, ?, ?, ?, ?, ?
		)
		ON CONFLICT(source_key) DO UPDATE SET
			session_id                = excluded.session_id,
			source_instance_id        = excluded.source_instance_id,
			revision                  = excluded.revision,
			source_path               = excluded.source_path,
			source_format             = excluded.source_format,
			source_revision           = excluded.source_revision,
			source_fingerprint        = excluded.source_fingerprint,
			host                      = excluded.host,
			model_profile             = excluded.model_profile,
			title                     = excluded.title,
			is_subagent               = excluded.is_subagent,
			source_missing            = excluded.source_missing,
			metadata_state            = excluded.metadata_state,
			body_state                = excluded.body_state,
			access_decision           = excluded.access_decision,
			workspace_resolution_kind = excluded.workspace_resolution_kind,
			workspace_hint            = excluded.workspace_hint,
			resolved_repository_id    = excluded.resolved_repository_id,
			resolved_worktree_id      = excluded.resolved_worktree_id,
			prospective_repository_id = excluded.prospective_repository_id,
			prospective_worktree_id   = excluded.prospective_worktree_id,
			prospective_origin_closed = excluded.prospective_origin_closed,
			file_size                 = excluded.file_size,
			file_mtime_us             = excluded.file_mtime_us,
			started_at_us             = excluded.started_at_us,
			ended_at_us               = excluded.ended_at_us,
			updated_at_us             = excluded.updated_at_us,
			updated_seq               = excluded.updated_seq,
			metadata_json             = excluded.metadata_json
	`, s.SourceKey, s.SessionID, s.SourceInstanceID, s.Revision, s.SourcePath, s.SourceFormat,
		s.SourceRevision, s.SourceFingerprint, s.Host, s.ModelProfile, s.Title,
		s.IsSubagent, s.SourceMissing, s.MetadataState, s.BodyState, s.AccessDecision,
		s.WorkspaceResolutionKind, s.WorkspaceHint, s.ResolvedRepositoryID, s.ResolvedWorktreeID,
		s.ProspectiveRepositoryID, s.ProspectiveWorktreeID, s.ProspectiveOriginClosed,
		s.FileSize, s.FileMtimeUS, s.StartedAtUS, s.EndedAtUS, updatedAt, seq, s.MetadataJSON)
}

func (r *ReadTx) GetSession(sourceKey string, includeMissing bool) (*Session, error) {
	q := `
		SELECT source_key, session_id, source_instance_id, revision, source_path, source_format,
		       source_revision, source_fingerprint, host, model_profile, title,
		       is_subagent, source_missing, metadata_state, body_state, access_decision,
		       workspace_resolution_kind, workspace_hint, resolved_repository_id, resolved_worktree_id,
		       prospective_repository_id, prospective_worktree_id, prospective_origin_closed,
		       file_size, file_mtime_us, started_at_us, ended_at_us, updated_at_us, updated_seq, metadata_json
		FROM sessions WHERE source_key = ?
	`
	if !includeMissing {
		q += ` AND source_missing = 0`
	}
	s, err := queryOne(r.conn, q, func(stmt *sqlite3.Stmt) (Session, error) {
		return scanSession(stmt), nil
	}, sourceKey)
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func scanSession(stmt *sqlite3.Stmt) Session {
	return Session{
		SourceKey:               stmt.ColumnText(0),
		SessionID:               stmt.ColumnText(1),
		SourceInstanceID:        scanNullText(stmt, 2),
		Revision:                stmt.ColumnInt64(3),
		SourcePath:              stmt.ColumnText(4),
		SourceFormat:            stmt.ColumnText(5),
		SourceRevision:          stmt.ColumnText(6),
		SourceFingerprint:       stmt.ColumnText(7),
		Host:                    scanNullText(stmt, 8),
		ModelProfile:            scanNullText(stmt, 9),
		Title:                   scanNullText(stmt, 10),
		IsSubagent:              scanBool(stmt, 11),
		SourceMissing:           scanBool(stmt, 12),
		MetadataState:           stmt.ColumnText(13),
		BodyState:               stmt.ColumnText(14),
		AccessDecision:          scanNullText(stmt, 15),
		WorkspaceResolutionKind: stmt.ColumnText(16),
		WorkspaceHint:           scanNullText(stmt, 17),
		ResolvedRepositoryID:    scanNullText(stmt, 18),
		ResolvedWorktreeID:      scanNullText(stmt, 19),
		ProspectiveRepositoryID: scanNullText(stmt, 20),
		ProspectiveWorktreeID:   scanNullText(stmt, 21),
		ProspectiveOriginClosed: scanNullBool(stmt, 22),
		FileSize:                stmt.ColumnInt64(23),
		FileMtimeUS:             stmt.ColumnInt64(24),
		StartedAtUS:             scanNullInt64(stmt, 25),
		EndedAtUS:               scanNullInt64(stmt, 26),
		UpdatedAtUS:             stmt.ColumnInt64(27),
		UpdatedSeq:              stmt.ColumnInt64(28),
		MetadataJSON:            stmt.ColumnText(29),
	}
}

type SourceCatalogQuery struct {
	Limit            int
	AfterCursor      string
	IncludeSubagents bool
	ImportedOnly     bool
	UnassignedOnly   bool
	SessionID        string
	SourceInstanceID string
	SessionIDPrefix  string
	RepositoryID     string
	WorktreeID       string
	TaskID           string
	Host             string
}

type SourceCatalogPage struct {
	Items      []Session
	NextCursor string
	HasMore    bool
	TotalCount int64
}

func FormatSourceCatalogCursor(updatedAtUS int64, sourceKey string) string {
	return strconv.FormatInt(updatedAtUS, 10) + ":" + sourceKey
}

func parseSourceCatalogCursor(cursor string) (int64, string, error) {
	tsStr, key, ok := strings.Cut(cursor, ":")
	if !ok || tsStr == "" || key == "" {
		return 0, "", fmt.Errorf("%w: invalid source_catalog cursor", ErrInvalidInput)
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		return 0, "", fmt.Errorf("%w: invalid source_catalog cursor timestamp", ErrInvalidInput)
	}
	return ts, key, nil
}

func (r *ReadTx) resolveTaskRequestRootSources(taskID string) (instIDs, sessIDs []string, err error) {
	if r == nil || r.conn == nil || taskID == "" {
		return nil, nil, nil
	}
	tStmt, _, err := r.conn.Prepare(`SELECT payload_json FROM tasks WHERE task_id = ? AND is_current = 1`)
	if err != nil {
		return nil, nil, err
	}
	tStmt.BindText(1, taskID)
	refSet := make(map[string]struct{})
	for tStmt.Step() {
		var tp struct {
			RequestRootRefs []string `json:"request_root_refs"`
		}
		if json.Unmarshal([]byte(tStmt.ColumnText(0)), &tp) == nil {
			for _, ref := range tp.RequestRootRefs {
				if ref != "" {
					refSet[ref] = struct{}{}
				}
			}
		}
	}
	tErr := tStmt.Err()
	tStmt.Close()
	if tErr != nil || len(refSet) == 0 {
		return nil, nil, tErr
	}

	refs := make([]string, 0, len(refSet))
	for ref := range refSet {
		refs = append(refs, ref)
	}
	sort.Strings(refs)

	instSet := make(map[string]struct{})
	sessSet := make(map[string]struct{})
	const batchSize = 64
	for start := 0; start < len(refs); start += batchSize {
		end := min(start+batchSize, len(refs))
		batch := refs[start:end]
		ph := strings.Repeat("?,", len(batch))
		ph = ph[:len(ph)-1]
		sStmt, _, err := r.conn.Prepare(`
			SELECT DISTINCT source_instance_id, source_session_ref
			FROM source_records
			WHERE source_observation_id IN (` + ph + `) OR source_receipt_id IN (` + ph + `)
		`)
		if err != nil {
			return nil, nil, err
		}
		idx := 1
		for range 2 {
			for _, ref := range batch {
				sStmt.BindText(idx, ref)
				idx++
			}
		}
		for sStmt.Step() {
			if v := sStmt.ColumnText(0); v != "" {
				instSet[v] = struct{}{}
			}
			if v := sStmt.ColumnText(1); v != "" {
				sessSet[v] = struct{}{}
			}
		}
		sErr := sStmt.Err()
		sStmt.Close()
		if sErr != nil {
			return nil, nil, sErr
		}
	}
	for id := range instSet {
		instIDs = append(instIDs, id)
	}
	for id := range sessSet {
		sessIDs = append(sessIDs, id)
	}
	sort.Strings(instIDs)
	sort.Strings(sessIDs)
	return instIDs, sessIDs, nil
}

// ListSourceCatalog hides subagents unless IncludeSubagents is set or SessionID/SourceInstanceID is exact;
// SessionIDPrefix requires >= 4 chars.
func (r *ReadTx) ListSourceCatalog(q SourceCatalogQuery) (*SourceCatalogPage, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 50
	}
	if q.SessionIDPrefix != "" && len(q.SessionIDPrefix) < 4 {
		return nil, fmt.Errorf("%w: session_id prefix must be at least 4 characters", ErrInvalidInput)
	}

	conds := []string{
		`s.source_missing = 0`,
		repoReadableCond("s.resolved_repository_id"),
		worktreeReadableCond("s.resolved_worktree_id"),
		repoReadableCond("s.prospective_repository_id"),
		worktreeReadableCond("s.prospective_worktree_id"),
		`NOT EXISTS (` +
			`SELECT 1 FROM source_records sr_chk` +
			` WHERE sr_chk.source_instance_id = COALESCE(s.source_instance_id, s.source_key)` +
			` AND (` + repoBlockedCond("sr_chk.repository_id") +
			` OR ` + worktreeBlockedCond("sr_chk.worktree_id") + `))`,
	}
	var args []any

	exactLookup := q.SessionID != "" || q.SourceInstanceID != ""
	if !q.IncludeSubagents && !exactLookup {
		conds = append(conds, `s.is_subagent = 0`)
	}
	if q.ImportedOnly {
		conds = append(conds, `s.body_state IN ('imported', 'partial')`)
	}
	if q.UnassignedOnly {
		conds = append(conds, `s.resolved_repository_id IS NULL AND s.resolved_worktree_id IS NULL`)
	}
	if q.SessionID != "" {
		conds = append(conds, `s.session_id = ?`)
		args = append(args, q.SessionID)
	}
	if q.SourceInstanceID != "" {
		conds = append(conds, `s.source_instance_id = ?`)
		args = append(args, q.SourceInstanceID)
	}
	if q.SessionIDPrefix != "" {
		conds = append(conds, `substr(s.session_id, 1, ?) = ?`)
		args = append(args, int64(len(q.SessionIDPrefix)), q.SessionIDPrefix)
	}
	if q.RepositoryID != "" {
		conds = append(conds, `s.resolved_repository_id = ?`)
		args = append(args, q.RepositoryID)
	}
	if q.WorktreeID != "" {
		conds = append(conds, `s.resolved_worktree_id = ?`)
		args = append(args, q.WorktreeID)
	}
	if q.TaskID != "" {
		taskConds := []string{
			`EXISTS (` +
				`SELECT 1 FROM source_records sr_t WHERE sr_t.task_id = ?` +
				` AND (sr_t.source_instance_id = COALESCE(s.source_instance_id, s.source_key)` +
				` OR sr_t.source_session_ref = s.session_id))`,
			`EXISTS (` +
				`SELECT 1 FROM episode_sessions es_t` +
				` JOIN work_episodes ep_t ON ep_t.episode_id = es_t.episode_id AND ep_t.is_current = 1` +
				` WHERE ep_t.task_id = ? AND es_t.session_id = s.session_id)`,
			`EXISTS (` +
				`SELECT 1 FROM work_attempts wa_t` +
				` JOIN episode_sessions es_a ON es_a.episode_id = wa_t.episode_id` +
				` WHERE wa_t.task_id = ? AND wa_t.episode_id IS NOT NULL AND es_a.session_id = s.session_id)`,
			`EXISTS (` +
				`SELECT 1 FROM work_bindings wb_t` +
				` JOIN episode_sessions es_b ON es_b.episode_id = wb_t.episode_id` +
				` WHERE wb_t.primary_task_id = ? AND wb_t.episode_id IS NOT NULL AND es_b.session_id = s.session_id)`,
			`EXISTS (` +
				`SELECT 1 FROM workstreams ws_t` +
				` JOIN work_episodes ep_w ON ep_w.workstream_id = ws_t.workstream_id AND ep_w.is_current = 1` +
				` JOIN episode_sessions es_w ON es_w.episode_id = ep_w.episode_id` +
				` WHERE ws_t.task_id = ? AND es_w.session_id = s.session_id)`,
			`EXISTS (` +
				`SELECT 1 FROM semantic_digests sd_t` +
				` WHERE sd_t.task_id = ?` +
				` AND sd_t.source_instance_id = COALESCE(s.source_instance_id, s.source_key))`,
		}
		args = append(args, q.TaskID, q.TaskID, q.TaskID, q.TaskID, q.TaskID, q.TaskID)
		reqInsts, reqSesses, rErr := r.resolveTaskRequestRootSources(q.TaskID)
		if rErr != nil {
			return nil, rErr
		}
		if len(reqInsts) > 0 {
			ph := strings.Repeat("?,", len(reqInsts))
			ph = ph[:len(ph)-1]
			taskConds = append(taskConds, `COALESCE(s.source_instance_id, s.source_key) IN (`+ph+`)`)
			for _, id := range reqInsts {
				args = append(args, id)
			}
		}
		if len(reqSesses) > 0 {
			ph := strings.Repeat("?,", len(reqSesses))
			ph = ph[:len(ph)-1]
			taskConds = append(taskConds, `s.session_id IN (`+ph+`)`)
			for _, id := range reqSesses {
				args = append(args, id)
			}
		}
		conds = append(conds, `(`+strings.Join(taskConds, ` OR `)+`)`)
	}
	if q.Host != "" {
		conds = append(conds, `s.host = ?`)
		args = append(args, q.Host)
	}

	baseWhere := strings.Join(conds, ` AND `)
	totalCount, err := querySingleInt64(r.conn, `SELECT COUNT(*) FROM sessions s WHERE `+baseWhere, args...)
	if err != nil {
		return nil, err
	}

	pageConds := append([]string(nil), conds...)
	pageArgs := append([]any(nil), args...)

	if q.AfterCursor != "" {
		cUpdated, cKey, err := parseSourceCatalogCursor(q.AfterCursor)
		if err != nil {
			return nil, err
		}
		visArgs := append(append([]any(nil), args...), cUpdated, cKey)
		visCount, err := querySingleInt64(r.conn,
			`SELECT COUNT(*) FROM sessions s WHERE `+baseWhere+` AND s.updated_at_us = ? AND s.source_key = ?`,
			visArgs...)
		if err != nil {
			return nil, err
		}
		if visCount == 0 {
			return nil, fmt.Errorf("%w: source_catalog cursor not visible", ErrInvalidInput)
		}
		pageConds = append(pageConds, `(s.updated_at_us < ? OR (s.updated_at_us = ? AND s.source_key > ?))`)
		pageArgs = append(pageArgs, cUpdated, cUpdated, cKey)
	}
	pageArgs = append(pageArgs, int64(limit+1))

	items, hasMore, err := queryPage(r.conn, `
		SELECT s.source_key, s.session_id, s.source_instance_id, s.revision, s.source_path, s.source_format,
		       s.source_revision, s.source_fingerprint, s.host, s.model_profile, s.title,
		       s.is_subagent, s.source_missing, s.metadata_state, s.body_state, s.access_decision,
		       s.workspace_resolution_kind, s.workspace_hint, s.resolved_repository_id, s.resolved_worktree_id,
		       s.prospective_repository_id, s.prospective_worktree_id, s.prospective_origin_closed,
		       s.file_size, s.file_mtime_us, s.started_at_us, s.ended_at_us, s.updated_at_us, s.updated_seq, s.metadata_json
		FROM sessions s
		WHERE `+strings.Join(pageConds, ` AND `)+`
		ORDER BY s.updated_at_us DESC, s.source_key ASC
		LIMIT ?
	`, limit, func(stmt *sqlite3.Stmt) (Session, error) { return scanSession(stmt), nil }, pageArgs...)
	if err != nil {
		return nil, err
	}
	var nextCursor string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		nextCursor = FormatSourceCatalogCursor(last.UpdatedAtUS, last.SourceKey)
	}
	return &SourceCatalogPage{
		Items:      items,
		NextCursor: nextCursor,
		HasMore:    hasMore,
		TotalCount: totalCount,
	}, nil
}

func (tx *Tx) UpsertSourceWatermark(wm SourceWatermark) error {
	if wm.SourceInstanceID == "" || wm.SourceRevision == "" {
		return fmt.Errorf("%w: source_watermark requires source_instance_id and source_revision", ErrInvalidInput)
	}
	if wm.RevisionMode == "" {
		wm.RevisionMode = "append"
	}
	seq := wm.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO source_watermarks (
			source_instance_id, source_revision, previous_revision, revision_mode,
			admission_seq, source_sequence, confirmed_prefix_digest,
			earlier_fence_byte, earlier_through_byte, earlier_prefix_digest, updated_seq
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(source_instance_id, source_revision) DO UPDATE SET
			previous_revision       = excluded.previous_revision,
			revision_mode           = excluded.revision_mode,
			admission_seq           = excluded.admission_seq,
			source_sequence         = excluded.source_sequence,
			confirmed_prefix_digest = excluded.confirmed_prefix_digest,
			earlier_fence_byte      = excluded.earlier_fence_byte,
			earlier_through_byte    = excluded.earlier_through_byte,
			earlier_prefix_digest   = excluded.earlier_prefix_digest,
			updated_seq             = excluded.updated_seq
	`, wm.SourceInstanceID, wm.SourceRevision, wm.PreviousRevision, wm.RevisionMode,
		wm.AdmissionSeq, wm.SourceSequence, wm.ConfirmedPrefixDigest,
		wm.EarlierFenceByte, wm.EarlierThroughByte, wm.EarlierPrefixDigest, seq)
}

type SourceArchiveRevisionItem struct {
	Watermark SourceWatermark
	IsCurrent bool
}

type SourceArchiveRevisionCursor struct {
	IsCurrent      bool
	AdmissionSeq   int64
	SourceSequence int64
	SourceRevision string
}

func (r *ReadTx) CountSourceArchiveRevisions(sourceInstanceID string) (int64, error) {
	if sourceInstanceID == "" {
		return 0, fmt.Errorf("%w: empty source_instance_id", ErrInvalidInput)
	}
	return querySingleInt64(r.conn,
		`SELECT COUNT(*) FROM source_watermarks sw WHERE sw.source_instance_id = ? AND `+
			sourceInstanceReadableCond("sw.source_instance_id"),
		sourceInstanceID)
}

func (r *ReadTx) ListSourceArchiveRevisions(
	sourceInstanceID string,
	currentRevision string,
	after *SourceArchiveRevisionCursor,
	limit int,
) ([]SourceArchiveRevisionItem, bool, error) {
	if sourceInstanceID == "" {
		return nil, false, fmt.Errorf("%w: empty source_instance_id", ErrInvalidInput)
	}
	if after != nil && after.SourceRevision == "" {
		return nil, false, fmt.Errorf("%w: empty source_archive revision cursor", ErrInvalidInput)
	}
	if limit <= 0 {
		limit = 64
	}
	if currentRevision == "" {
		stmt, _, err := r.conn.Prepare(`SELECT source_revision FROM sessions WHERE source_instance_id = ? LIMIT 1`)
		if err != nil {
			return nil, false, err
		}
		stmt.BindText(1, sourceInstanceID)
		if stmt.Step() {
			currentRevision = stmt.ColumnText(0)
		}
		stmt.Close()
	}

	conds := []string{
		`sw.source_instance_id = ?`,
		sourceInstanceReadableCond("sw.source_instance_id"),
	}
	args := []any{currentRevision, sourceInstanceID}
	if after != nil {
		curInt := int64(0)
		if after.IsCurrent {
			curInt = 1
		}
		conds = append(conds, `(
			(CASE WHEN sw.source_revision = ? THEN 1 ELSE 0 END) < ?
			OR ((CASE WHEN sw.source_revision = ? THEN 1 ELSE 0 END) = ? AND sw.admission_seq < ?)
			OR ((CASE WHEN sw.source_revision = ? THEN 1 ELSE 0 END) = ? AND sw.admission_seq = ? AND sw.source_sequence < ?)
			OR ((CASE WHEN sw.source_revision = ? THEN 1 ELSE 0 END) = ? AND sw.admission_seq = ? AND sw.source_sequence = ? AND sw.source_revision < ?)
		)`)
		args = append(args,
			currentRevision, curInt,
			currentRevision, curInt, after.AdmissionSeq,
			currentRevision, curInt, after.AdmissionSeq, after.SourceSequence,
			currentRevision, curInt, after.AdmissionSeq, after.SourceSequence, after.SourceRevision,
		)
	}
	args = append(args, int64(limit+1))

	return queryPage(r.conn, `
		SELECT sw.source_instance_id, sw.source_revision, sw.previous_revision, sw.revision_mode,
		       sw.admission_seq, sw.source_sequence, sw.confirmed_prefix_digest,
		       sw.earlier_fence_byte, sw.earlier_through_byte, sw.earlier_prefix_digest, sw.updated_seq,
		       CASE WHEN sw.source_revision = ? THEN 1 ELSE 0 END AS is_current
		FROM source_watermarks sw
		WHERE `+strings.Join(conds, ` AND `)+`
		ORDER BY is_current DESC, sw.admission_seq DESC, sw.source_sequence DESC, sw.source_revision DESC
		LIMIT ?
	`, limit, func(stmt *sqlite3.Stmt) (SourceArchiveRevisionItem, error) {
		return SourceArchiveRevisionItem{
			Watermark: SourceWatermark{
				SourceInstanceID:      stmt.ColumnText(0),
				SourceRevision:        stmt.ColumnText(1),
				PreviousRevision:      scanNullText(stmt, 2),
				RevisionMode:          stmt.ColumnText(3),
				AdmissionSeq:          stmt.ColumnInt64(4),
				SourceSequence:        stmt.ColumnInt64(5),
				ConfirmedPrefixDigest: scanNullText(stmt, 6),
				EarlierFenceByte:      scanNullInt64(stmt, 7),
				EarlierThroughByte:    scanNullInt64(stmt, 8),
				EarlierPrefixDigest:   scanNullText(stmt, 9),
				UpdatedSeq:            stmt.ColumnInt64(10),
			},
			IsCurrent: scanBool(stmt, 11),
		}, nil
	}, args...)
}

func (tx *Tx) UpsertSourceRecord(rec SourceRecord) error {
	if rec.SourceObservationID == "" || rec.SourceReceiptID == "" {
		return fmt.Errorf("%w: source_record requires source_observation_id and source_receipt_id", ErrInvalidInput)
	}
	seq := rec.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO source_records (
			source_observation_id, source_receipt_id, source_instance_id, source_revision,
			source_record_identity, source_session_ref, source_kind, observation_role, archive_mode,
			source_sequence, source_sequence_origin, close_watermark, byte_start, byte_end,
			cas_ref, protected_length, original_length, event_time_us, recorded_at_us,
			repository_id, worktree_id, task_id,
			has_unsupported_class, has_lifecycle, is_weak_session_import,
			surface_text, surface_span_hash, suppression_ref_hash, surface_seq,
			updated_seq, receipt_json, observation_json, surface_json
		) VALUES (
			?, ?, ?, ?,
			?, ?, ?, ?, ?,
			?, ?, ?, ?, ?,
			?, ?, ?, ?, ?,
			?, ?, ?,
			?, ?, ?,
			?, ?, ?, ?,
			?, ?, ?, ?
		)
		ON CONFLICT(source_observation_id) DO UPDATE SET
			source_receipt_id      = excluded.source_receipt_id,
			source_revision        = excluded.source_revision,
			source_record_identity = excluded.source_record_identity,
			source_session_ref     = excluded.source_session_ref,
			source_kind            = excluded.source_kind,
			observation_role       = excluded.observation_role,
			archive_mode           = excluded.archive_mode,
			source_sequence        = excluded.source_sequence,
			source_sequence_origin = excluded.source_sequence_origin,
			close_watermark        = excluded.close_watermark,
			byte_start             = excluded.byte_start,
			byte_end               = excluded.byte_end,
			cas_ref                = excluded.cas_ref,
			protected_length       = excluded.protected_length,
			original_length        = excluded.original_length,
			event_time_us          = excluded.event_time_us,
			recorded_at_us         = excluded.recorded_at_us,
			repository_id          = excluded.repository_id,
			worktree_id            = excluded.worktree_id,
			task_id                = excluded.task_id,
			has_unsupported_class  = excluded.has_unsupported_class,
			has_lifecycle          = excluded.has_lifecycle,
			is_weak_session_import = excluded.is_weak_session_import,
			surface_text           = excluded.surface_text,
			surface_span_hash      = excluded.surface_span_hash,
			suppression_ref_hash   = excluded.suppression_ref_hash,
			surface_seq            = excluded.surface_seq,
			updated_seq            = excluded.updated_seq,
			receipt_json           = excluded.receipt_json,
			observation_json       = excluded.observation_json,
			surface_json           = excluded.surface_json
	`, rec.SourceObservationID, rec.SourceReceiptID, rec.SourceInstanceID, rec.SourceRevision,
		rec.SourceRecordIdentity, rec.SourceSessionRef, rec.SourceKind, rec.ObservationRole, rec.ArchiveMode,
		rec.SourceSequence, rec.SourceSequenceOrigin, rec.CloseWatermark, rec.ByteStart, rec.ByteEnd,
		rec.CasRef, rec.ProtectedLength, rec.OriginalLength, rec.EventTimeUS, rec.RecordedAtUS,
		rec.RepositoryID, rec.WorktreeID, rec.TaskID,
		rec.HasUnsupportedClass, rec.HasLifecycle, rec.IsWeakSessionImport,
		rec.SurfaceText, rec.SurfaceSpanHash, rec.SuppressionRefHash, rec.SurfaceSeq,
		seq, rec.ReceiptJSON, rec.ObservationJSON, rec.SurfaceJSON)
}

const sourceRecordSelectCols = `
	source_observation_id, source_receipt_id, source_instance_id, source_revision,
	source_record_identity, source_session_ref, source_kind, observation_role, archive_mode,
	source_sequence, source_sequence_origin, close_watermark, byte_start, byte_end,
	cas_ref, protected_length, original_length, event_time_us, recorded_at_us,
	repository_id, worktree_id, task_id,
	has_unsupported_class, has_lifecycle, is_weak_session_import,
	surface_text, surface_span_hash, suppression_ref_hash, surface_seq,
	updated_seq, receipt_json, observation_json, surface_json`

func ScanSourceRecord(stmt *sqlite3.Stmt) SourceRecord {
	return SourceRecord{
		SourceObservationID:  stmt.ColumnText(0),
		SourceReceiptID:      stmt.ColumnText(1),
		SourceInstanceID:     stmt.ColumnText(2),
		SourceRevision:       stmt.ColumnText(3),
		SourceRecordIdentity: stmt.ColumnText(4),
		SourceSessionRef:     stmt.ColumnText(5),
		SourceKind:           stmt.ColumnText(6),
		ObservationRole:      stmt.ColumnText(7),
		ArchiveMode:          stmt.ColumnText(8),
		SourceSequence:       stmt.ColumnInt64(9),
		SourceSequenceOrigin: scanNullInt64(stmt, 10),
		CloseWatermark:       scanNullInt64(stmt, 11),
		ByteStart:            scanNullInt64(stmt, 12),
		ByteEnd:              scanNullInt64(stmt, 13),
		CasRef:               stmt.ColumnText(14),
		ProtectedLength:      stmt.ColumnInt64(15),
		OriginalLength:       stmt.ColumnInt64(16),
		EventTimeUS:          stmt.ColumnInt64(17),
		RecordedAtUS:         stmt.ColumnInt64(18),
		RepositoryID:         scanNullText(stmt, 19),
		WorktreeID:           scanNullText(stmt, 20),
		TaskID:               scanNullText(stmt, 21),
		HasUnsupportedClass:  scanBool(stmt, 22),
		HasLifecycle:         scanBool(stmt, 23),
		IsWeakSessionImport:  scanBool(stmt, 24),
		SurfaceText:          scanNullText(stmt, 25),
		SurfaceSpanHash:      scanNullText(stmt, 26),
		SuppressionRefHash:   scanNullText(stmt, 27),
		SurfaceSeq:           scanNullInt64(stmt, 28),
		UpdatedSeq:           stmt.ColumnInt64(29),
		ReceiptJSON:          stmt.ColumnText(30),
		ObservationJSON:      stmt.ColumnText(31),
		SurfaceJSON:          scanNullText(stmt, 32),
	}
}

func scanSourceRecord(stmt *sqlite3.Stmt) SourceRecord { return ScanSourceRecord(stmt) }

func (r *ReadTx) ListSourceRecordsBySession(sessionID string) ([]SourceRecord, error) {
	if sessionID == "" {
		return []SourceRecord{}, nil
	}
	q := `SELECT ` + sourceRecordSelectCols + `
		FROM source_records
		WHERE source_session_ref = ?
		ORDER BY updated_seq ASC, source_observation_id ASC`
	return sqlite.QueryAll(r.conn, q, func(stmt *sqlite3.Stmt) (SourceRecord, error) {
		return ScanSourceRecord(stmt), nil
	}, sessionID)
}

func (r *ReadTx) ListSourceRecordsByObsIDs(obsIDs []string) ([]SourceRecord, error) {
	unique := dedupSortedNonEmpty(obsIDs)
	if len(unique) == 0 {
		return []SourceRecord{}, nil
	}
	out := make([]SourceRecord, 0, len(unique))
	for start := 0; start < len(unique); start += scopeBatchSize {
		chunk := unique[start:min(start+scopeBatchSize, len(unique))]
		q := `SELECT ` + sourceRecordSelectCols + `
			FROM source_records
			WHERE source_observation_id IN (` + placeholders(len(chunk)) + `)`
		if err := sqlite.ForEach(r.conn, q, func(stmt *sqlite3.Stmt) error {
			out = append(out, ScanSourceRecord(stmt))
			return nil
		}, stringsToAnyArgs(chunk)...); err != nil {
			return nil, err
		}
	}
	return out, nil
}

type SourceArchiveRecordCursor struct {
	SourceSequence  int64
	SourceReceiptID string
}

type SourceArchiveRecordsQuery struct {
	SourceInstanceID string
	SourceRevision   string
	FromSequence     *int64
	UntilSequence    *int64
	After            *SourceArchiveRecordCursor
	Limit            int
}

func buildSourceArchiveRecordsWhere(q SourceArchiveRecordsQuery) ([]string, []any, error) {
	if q.SourceInstanceID == "" || q.SourceRevision == "" {
		return nil, nil, fmt.Errorf("%w: source_archive records require source_instance_id and source_revision", ErrInvalidInput)
	}
	conds := []string{
		`sr.source_instance_id = ?`,
		`sr.source_revision = ?`,
		repoReadableCond("sr.repository_id"),
		worktreeReadableCond("sr.worktree_id"),
		sourceInstanceReadableCond("sr.source_instance_id"),
	}
	args := []any{q.SourceInstanceID, q.SourceRevision}
	if q.FromSequence != nil {
		conds = append(conds, `sr.source_sequence >= ?`)
		args = append(args, *q.FromSequence)
	}
	if q.UntilSequence != nil {
		conds = append(conds, `sr.source_sequence < ?`)
		args = append(args, *q.UntilSequence)
	}
	return conds, args, nil
}

func (r *ReadTx) CountSourceArchiveRecords(q SourceArchiveRecordsQuery) (int64, error) {
	conds, args, err := buildSourceArchiveRecordsWhere(q)
	if err != nil {
		return 0, err
	}
	return querySingleInt64(r.conn,
		`SELECT COUNT(*) FROM source_records sr WHERE `+strings.Join(conds, ` AND `),
		args...)
}

func (r *ReadTx) ListSourceArchiveRecords(q SourceArchiveRecordsQuery) ([]SourceRecord, bool, error) {
	conds, args, err := buildSourceArchiveRecordsWhere(q)
	if err != nil {
		return nil, false, err
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	if q.After != nil {
		if q.After.SourceReceiptID == "" {
			return nil, false, fmt.Errorf("%w: empty source_archive record cursor", ErrInvalidInput)
		}
		conds = append(conds, `(sr.source_sequence > ? OR (sr.source_sequence = ? AND sr.source_receipt_id > ?))`)
		args = append(args, q.After.SourceSequence, q.After.SourceSequence, q.After.SourceReceiptID)
	}
	args = append(args, int64(limit+1))

	return queryPage(r.conn, `
		SELECT sr.source_observation_id, sr.source_receipt_id, sr.source_instance_id, sr.source_revision,
		       sr.source_record_identity, sr.source_session_ref, sr.source_kind, sr.observation_role, sr.archive_mode,
		       sr.source_sequence, sr.source_sequence_origin, sr.close_watermark, sr.byte_start, sr.byte_end,
		       sr.cas_ref, sr.protected_length, sr.original_length, sr.event_time_us, sr.recorded_at_us,
		       sr.repository_id, sr.worktree_id, sr.task_id,
		       sr.has_unsupported_class, sr.has_lifecycle, sr.is_weak_session_import,
		       sr.surface_text, sr.surface_span_hash, sr.suppression_ref_hash, sr.surface_seq,
		       sr.updated_seq, sr.receipt_json, sr.observation_json, sr.surface_json
		FROM source_records sr
		WHERE `+strings.Join(conds, ` AND `)+`
		ORDER BY sr.source_sequence ASC, sr.source_receipt_id ASC
		LIMIT ?
	`, limit, func(stmt *sqlite3.Stmt) (SourceRecord, error) { return ScanSourceRecord(stmt), nil }, args...)
}

type PassiveSourceRecentItem struct {
	Kind         string
	ID           string
	RepositoryID *string
	UpdatedSeq   int64
	PayloadJSON  string
}

func (r *ReadTx) ListPassiveSourceRecent(repositoryID string, limit int) ([]PassiveSourceRecentItem, bool, error) {
	if limit <= 0 || limit > 32 {
		limit = 32
	}
	var repoFilterRec, repoFilterDig string
	var args []any
	if repositoryID != "" {
		repoFilterRec = ` AND sr.repository_id = ?`
		repoFilterDig = ` AND sd.repository_id = ?`
	}

	q := `
		SELECT kind, id, repository_id, updated_seq, payload_json FROM (
			SELECT 'source_record' AS kind, sr.source_receipt_id AS id, sr.repository_id, sr.updated_seq, sr.receipt_json AS payload_json
			FROM source_records sr
			WHERE (sr.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = sr.repository_id))` + repoFilterRec + `
			UNION ALL
			SELECT 'semantic_digest' AS kind, sd.semantic_digest_id AS id, sd.repository_id, sd.updated_seq, sd.payload_json
			FROM semantic_digests sd
			WHERE (sd.repository_id IS NULL OR NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = sd.repository_id))` + repoFilterDig + `
		)
		ORDER BY updated_seq DESC, id DESC
		LIMIT ?
	`
	if repositoryID != "" {
		args = append(args, repositoryID, repositoryID)
	}
	args = append(args, int64(limit+1))

	return queryPage(r.conn, q, limit, func(stmt *sqlite3.Stmt) (PassiveSourceRecentItem, error) {
		return PassiveSourceRecentItem{
			Kind:         stmt.ColumnText(0),
			ID:           stmt.ColumnText(1),
			RepositoryID: scanNullText(stmt, 2),
			UpdatedSeq:   stmt.ColumnInt64(3),
			PayloadJSON:  stmt.ColumnText(4),
		}, nil
	}, args...)
}

func (tx *Tx) UpsertCaptureLane(lane CaptureLane) error {
	seq := lane.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO capture_lanes (
			execution_lane_id, lane_revision, status, actionable,
			latest_receipt_rev_id, receipt_actionable, updated_seq, lane_json, receipt_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(execution_lane_id) DO UPDATE SET
			lane_revision         = excluded.lane_revision,
			status                = excluded.status,
			actionable            = excluded.actionable,
			latest_receipt_rev_id = excluded.latest_receipt_rev_id,
			receipt_actionable    = excluded.receipt_actionable,
			updated_seq           = excluded.updated_seq,
			lane_json             = excluded.lane_json,
			receipt_json          = excluded.receipt_json
	`, lane.ExecutionLaneID, lane.LaneRevision, lane.Status, lane.Actionable,
		lane.LatestReceiptRevID, lane.ReceiptActionable, seq, lane.LaneJSON, lane.ReceiptJSON)
}

func (tx *Tx) UpsertCaptureGap(gap CaptureGap) error {
	seq := gap.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO capture_gaps (
			marker_id, source_instance_id, source_revision, session_ref,
			reconciled, reconciliation_revision, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(marker_id) DO UPDATE SET
			source_instance_id      = excluded.source_instance_id,
			source_revision         = excluded.source_revision,
			session_ref             = excluded.session_ref,
			reconciled              = excluded.reconciled,
			reconciliation_revision = excluded.reconciliation_revision,
			updated_seq             = excluded.updated_seq,
			payload_json            = excluded.payload_json
	`, gap.MarkerID, gap.SourceInstanceID, gap.SourceRevision, gap.SessionRef,
		gap.Reconciled, gap.ReconciliationRevision, seq, gap.PayloadJSON)
}
