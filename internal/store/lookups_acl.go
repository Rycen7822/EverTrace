package store

import (
	"errors"
	"fmt"

	"evertrace/internal/sqliteutil"
	"github.com/ncruces/go-sqlite3"
)

// AdmittedWorktree describes one active worktree belonging to an admitted
// (non-purged, non-disabled, non-revoked) repository.
type AdmittedWorktree struct {
	RepositoryID string
	WorktreeID   string
	CurrentPath  string
}

func mapQueryOneErr(err error) error {
	if errors.Is(err, sqliteutil.ErrNotFound) {
		return ErrNotFound
	}
	if errors.Is(err, sqliteutil.ErrUnsupportedArg) {
		return fmt.Errorf("%w: %v", ErrInvalidInput, err)
	}
	return err
}

func scanCoreMembership(stmt *sqlite3.Stmt) CoreMembership {
	return CoreMembership{
		MembershipRevisionID: stmt.ColumnText(0),
		CoreMembershipID:     stmt.ColumnText(1),
		IsCurrent:            scanBool(stmt, 2),
		ScopeKind:            stmt.ColumnText(3),
		RepositoryID:         scanNullText(stmt, 4),
		AtomRevisionID:       stmt.ColumnText(5),
		SupportContractRef:   stmt.ColumnText(6),
		Active:               scanBool(stmt, 7),
		OccurredAtUS:         stmt.ColumnInt64(8),
		IngestedAtUS:         stmt.ColumnInt64(9),
		UpdatedSeq:           stmt.ColumnInt64(10),
		PayloadJSON:          stmt.ColumnText(11),
	}
}

func scanProcedureNegativeEvidence(stmt *sqlite3.Stmt) ProcedureNegativeEvidence {
	return ProcedureNegativeEvidence{
		NegativeEvidenceID:  stmt.ColumnText(0),
		ProcedureRevisionID: stmt.ColumnText(1),
		TaskID:              stmt.ColumnText(2),
		RepositoryID:        scanNullText(stmt, 3),
		WorktreeID:          scanNullText(stmt, 4),
		Level:               stmt.ColumnText(5),
		ReviewStatus:        stmt.ColumnText(6),
		LatestReviewID:      scanNullText(stmt, 7),
		UpdatedSeq:          stmt.ColumnInt64(8),
		PayloadJSON:         stmt.ColumnText(9),
		LatestReviewJSON:    scanNullText(stmt, 10),
	}
}

func scanGovernanceAuditEvent(stmt *sqlite3.Stmt) GovernanceAuditEvent {
	return GovernanceAuditEvent{
		AuditID:      stmt.ColumnText(0),
		RequestID:    stmt.ColumnText(1),
		Actor:        stmt.ColumnText(2),
		Action:       stmt.ColumnText(3),
		TargetKind:   stmt.ColumnText(4),
		TargetID:     stmt.ColumnText(5),
		ReviewDigest: scanNullText(stmt, 6),
		OccurredAtUS: stmt.ColumnInt64(7),
		UpdatedSeq:   stmt.ColumnInt64(8),
		PayloadJSON:  stmt.ColumnText(9),
	}
}

// ============================================================================
// Typed By-Ref Object Getters
// ============================================================================

// GetAtomByRef fetches an atom row by revision_id or current atom_id.
func (r *ReadTx) GetAtomByRef(revOrID string) (*Atom, error) {
	if revOrID == "" {
		return nil, ErrNotFound
	}
	a, err := sqliteutil.QueryOne(r.conn, `
		SELECT revision_id, atom_id, is_current, parent_revision_id, kind, scope_kind,
		       repository_id, worktree_id, task_id, lifecycle_status, epistemic_status,
		       authority, support_state, subject, predicate, text,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM atoms
		WHERE revision_id = ? OR (atom_id = ? AND is_current = 1)
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (Atom, error) { return scanAtom(stmt), nil }, revOrID, revOrID)
	if err != nil {
		return nil, mapQueryOneErr(err)
	}
	return &a, nil
}

// GetProcedureByRef fetches a procedure row by revision_id or current procedure_id.
func (r *ReadTx) GetProcedureByRef(revOrID string) (*Procedure, error) {
	if revOrID == "" {
		return nil, ErrNotFound
	}
	p, err := sqliteutil.QueryOne(r.conn, `
		SELECT revision_id, procedure_id, is_current, scope_kind, repository_id, worktree_id,
		       publication_state, support_state, title, summary,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM procedures
		WHERE revision_id = ? OR (procedure_id = ? AND is_current = 1)
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (Procedure, error) { return scanProcedure(stmt), nil }, revOrID, revOrID)
	if err != nil {
		return nil, mapQueryOneErr(err)
	}
	return &p, nil
}

// GetWorkEpisodeByRef fetches a work_episode row by revision_id or current episode_id.
func (r *ReadTx) GetWorkEpisodeByRef(revOrID string) (*WorkEpisode, error) {
	if revOrID == "" {
		return nil, ErrNotFound
	}
	ep, err := sqliteutil.QueryOne(r.conn, `
		SELECT revision_id, episode_id, is_current, task_id, workstream_id, repository_id, worktree_id,
		       lifecycle_status, boundary_status, source_watermark, semantic_watermark,
		       has_open_loops, open_loop_count, actionable, started_at_us, ended_at_us,
		       occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM work_episodes
		WHERE revision_id = ? OR (episode_id = ? AND is_current = 1)
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (WorkEpisode, error) { return scanWorkEpisode(stmt), nil }, revOrID, revOrID)
	if err != nil {
		return nil, mapQueryOneErr(err)
	}
	return &ep, nil
}

// GetSemanticDigestByID fetches a semantic_digest row by semantic_digest_id.
func (r *ReadTx) GetSemanticDigestByID(digestID string) (*SemanticDigest, error) {
	if digestID == "" {
		return nil, ErrNotFound
	}
	d, err := sqliteutil.QueryOne(r.conn, `
		SELECT semantic_digest_id, episode_id, source_instance_id, status, trigger_kind,
		       from_watermark, to_watermark, repository_id, worktree_id, task_id,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM semantic_digests
		WHERE semantic_digest_id = ?
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (SemanticDigest, error) { return scanSemanticDigest(stmt), nil }, digestID)
	if err != nil {
		return nil, mapQueryOneErr(err)
	}
	return &d, nil
}

// GetProposalByRef fetches a proposal row by proposal_revision_id or current proposal_id.
func (r *ReadTx) GetProposalByRef(revOrID string) (*Proposal, error) {
	if revOrID == "" {
		return nil, ErrNotFound
	}
	p, err := sqliteutil.QueryOne(r.conn, `
		SELECT proposal_revision_id, proposal_id, is_current, target_kind, target_id,
		       base_revision_id, operation, status, created_by, acceptance_authority,
		       review_reason, scope_kind, repository_id, worktree_id, task_id,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM proposals
		WHERE proposal_revision_id = ? OR (proposal_id = ? AND is_current = 1)
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (Proposal, error) { return scanProposal(stmt), nil }, revOrID, revOrID)
	if err != nil {
		return nil, mapQueryOneErr(err)
	}
	return &p, nil
}

// GetCoreMembershipByRef fetches a core_membership row by membership_revision_id
// or current core_membership_id.
func (r *ReadTx) GetCoreMembershipByRef(revOrID string) (*CoreMembership, error) {
	if revOrID == "" {
		return nil, ErrNotFound
	}
	cm, err := sqliteutil.QueryOne(r.conn, `
		SELECT membership_revision_id, core_membership_id, is_current, scope_kind, repository_id,
		       atom_revision_id, support_contract_ref, active,
		       occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM core_memberships
		WHERE membership_revision_id = ? OR (core_membership_id = ? AND is_current = 1)
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (CoreMembership, error) { return scanCoreMembership(stmt), nil }, revOrID, revOrID)
	if err != nil {
		return nil, mapQueryOneErr(err)
	}
	return &cm, nil
}

// GetSourceRecordByRef fetches a source_record matching either ref or rev as
// source_observation_id or source_receipt_id.
func (r *ReadTx) GetSourceRecordByRef(ref, rev string) (*SourceRecord, error) {
	if ref == "" && rev == "" {
		return nil, ErrNotFound
	}
	if ref == "" {
		ref = rev
	}
	if rev == "" {
		rev = ref
	}
	rec, err := sqliteutil.QueryOne(r.conn, `
		SELECT source_observation_id, source_receipt_id, source_instance_id, source_revision,
		       source_record_identity, source_session_ref, source_kind, observation_role, archive_mode,
		       source_sequence, source_sequence_origin, close_watermark, byte_start, byte_end,
		       cas_ref, protected_length, original_length, event_time_us, recorded_at_us,
		       repository_id, worktree_id, task_id,
		       has_unsupported_class, has_lifecycle, is_weak_session_import,
		       surface_text, surface_span_hash, suppression_ref_hash, surface_seq,
		       updated_seq, receipt_json, observation_json, surface_json
		FROM source_records
		WHERE source_observation_id = ? OR source_receipt_id = ?
		   OR source_observation_id = ? OR source_receipt_id = ?
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (SourceRecord, error) { return scanSourceRecord(stmt), nil }, ref, ref, rev, rev)
	if err != nil {
		return nil, mapQueryOneErr(err)
	}
	return &rec, nil
}

// ListProcedureNegativesByRevision returns up to limit (default 16) negative
// evidence records for procRevID ordered newest-first.
func (r *ReadTx) ListProcedureNegativesByRevision(procRevID string, limit int) ([]ProcedureNegativeEvidence, error) {
	if procRevID == "" {
		return []ProcedureNegativeEvidence{}, nil
	}
	if limit <= 0 {
		limit = 16
	}
	return sqliteutil.QueryAll(r.conn, `
		SELECT negative_evidence_id, procedure_revision_id, task_id, repository_id, worktree_id,
		       level, review_status, latest_review_id, updated_seq, payload_json, latest_review_json
		FROM procedure_negative_evidence
		WHERE procedure_revision_id = ?
		ORDER BY updated_seq DESC, negative_evidence_id DESC
		LIMIT ?
	`, func(stmt *sqlite3.Stmt) (ProcedureNegativeEvidence, error) {
		return scanProcedureNegativeEvidence(stmt), nil
	}, procRevID, int64(limit))
}

// GetNegativeEvidenceByRef fetches a procedure_negative_evidence row by
// negative_evidence_id or latest_review_id.
func (r *ReadTx) GetNegativeEvidenceByRef(id string) (*ProcedureNegativeEvidence, error) {
	if id == "" {
		return nil, ErrNotFound
	}
	row, err := sqliteutil.QueryOne(r.conn, `
		SELECT negative_evidence_id, procedure_revision_id, task_id, repository_id, worktree_id,
		       level, review_status, latest_review_id, updated_seq, payload_json, latest_review_json
		FROM procedure_negative_evidence
		WHERE negative_evidence_id = ? OR latest_review_id = ?
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (ProcedureNegativeEvidence, error) {
		return scanProcedureNegativeEvidence(stmt), nil
	}, id, id)
	if err != nil {
		return nil, mapQueryOneErr(err)
	}
	return &row, nil
}

// ============================================================================
// Visibility Predicates (ReadTx-safe, never open nested ReadTx)
// ============================================================================

// IsRepositoryReadable reports whether a referenced repository ID is readable
// under durable store gates (not purged, not user_disabled, not trust_revoked).
//
// Semantic contract for referenced-object ACLs: an unregistered repository ID
// (absent from both repositories and scope_purges, i.e. ErrNotFound) returns
// (true, nil). Callers enforcing explicit scope-selection existence checks
// ("missing" vs "access_denied") must check GetRepository/IsRepositoryPurged
// explicitly rather than conflating unregistered scopes with readability.
func (r *ReadTx) IsRepositoryReadable(repoID string) (bool, error) {
	if repoID == "" {
		return true, nil
	}
	purged, err := r.IsRepositoryPurged(repoID)
	if err != nil {
		return false, err
	}
	if purged {
		return false, nil
	}
	repo, err := r.GetRepository(repoID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return true, nil
		}
		return false, err
	}
	if repo.UserDisabled || repo.TrustRevoked {
		return false, nil
	}
	return true, nil
}

// IsScopeReadable reports whether the (repoID, worktreeID, taskID) tuple is
// readable under durable repository gates, worktree->repository ownership (all
// revisions), and the 6-table task controlling-repo closure.
func (r *ReadTx) IsScopeReadable(repoID, worktreeID, taskID string) (bool, error) {
	if repoID != "" {
		ok, err := r.IsRepositoryReadable(repoID)
		if err != nil || !ok {
			return ok, err
		}
	}
	if worktreeID != "" {
		blocked, err := r.isWorktreeBlocked(worktreeID)
		if err != nil || blocked {
			return !blocked, err
		}
	}
	if taskID != "" {
		return r.IsTaskReadable(taskID)
	}
	return true, nil
}

// IsSourceRecordReadable checks whether rec is readable across its direct
// (repository_id, worktree_id, task_id) scope and, when repository_id is unset,
// any linked session row's access_decision and resolved scope.
func (r *ReadTx) IsSourceRecordReadable(rec *SourceRecord) (bool, error) {
	if rec == nil {
		return false, nil
	}
	repoID, wtID, taskID := "", "", ""
	if rec.RepositoryID != nil {
		repoID = *rec.RepositoryID
	}
	if rec.WorktreeID != nil {
		wtID = *rec.WorktreeID
	}
	if rec.TaskID != nil {
		taskID = *rec.TaskID
	}
	ok, err := r.IsScopeReadable(repoID, wtID, taskID)
	if err != nil || !ok {
		return ok, err
	}
	if repoID == "" && (rec.SourceInstanceID != "" || rec.SourceSessionRef != "") {
		type sessScope struct {
			repoID   string
			wtID     string
			decision string
		}
		rows, qErr := sqliteutil.QueryAll(r.conn, `
			SELECT COALESCE(resolved_repository_id, ''), COALESCE(resolved_worktree_id, ''),
			       COALESCE(access_decision, '')
			FROM sessions
			WHERE ((? <> '' AND (source_key = ? OR source_instance_id = ?))
			    OR (? <> '' AND session_id = ?))
			  AND (access_decision = 'revoked'
			    OR resolved_repository_id IS NOT NULL
			    OR resolved_worktree_id IS NOT NULL)
		`, func(stmt *sqlite3.Stmt) (sessScope, error) {
			return sessScope{
				repoID:   stmt.ColumnText(0),
				wtID:     stmt.ColumnText(1),
				decision: stmt.ColumnText(2),
			}, nil
		}, rec.SourceInstanceID, rec.SourceInstanceID, rec.SourceInstanceID,
			rec.SourceSessionRef, rec.SourceSessionRef)
		if qErr != nil {
			return false, qErr
		}
		for _, row := range rows {
			if row.decision == "revoked" {
				return false, nil
			}
			ok, sErr := r.IsScopeReadable(row.repoID, row.wtID, "")
			if sErr != nil || !ok {
				return ok, sErr
			}
		}
	}
	return true, nil
}

// IsSourceInstanceReadable checks whether srcInstID is readable across sessions
// (including access_decision == "revoked" and both resolved and prospective
// scopes) and retained source_records (including task closure).
func (r *ReadTx) IsSourceInstanceReadable(srcInstID string) (bool, error) {
	if srcInstID == "" {
		return true, nil
	}
	if ok, err := r.checkSessionsReadableWhere(
		`source_instance_id = ? OR source_key = ?`, srcInstID, srcInstID,
	); err != nil || !ok {
		return ok, err
	}
	return r.checkSourceRecordsReadableWhere(
		`source_instance_id = ? AND (repository_id IS NOT NULL OR worktree_id IS NOT NULL OR task_id IS NOT NULL)`,
		srcInstID,
	)
}

// IsSessionReadable checks whether (sessionID, srcInstID) is readable across
// IsSourceInstanceReadable, sessions (access_decision == "revoked" + resolved &
// prospective scopes), episode_sessions/work_episodes/workstreams, and
// source_records.
func (r *ReadTx) IsSessionReadable(sessionID, srcInstID string) (bool, error) {
	if srcInstID != "" {
		ok, err := r.IsSourceInstanceReadable(srcInstID)
		if err != nil || !ok {
			return ok, err
		}
	}
	if sessionID == "" {
		return true, nil
	}
	if ok, err := r.checkSessionsReadableWhere(`session_id = ?`, sessionID); err != nil || !ok {
		return ok, err
	}

	type epScopeRow struct {
		epRepo, epWt, epTask, wsRepo, wsWt string
	}
	epRows, err := sqliteutil.QueryAll(r.conn, `
		SELECT DISTINCT COALESCE(e.repository_id, ''), COALESCE(e.worktree_id, ''),
		       COALESCE(e.task_id, ''),
		       COALESCE(ws.repository_id, ''), COALESCE(ws.worktree_id, '')
		FROM episode_sessions es
		JOIN work_episodes e ON e.episode_id = es.episode_id AND e.is_current = 1
		LEFT JOIN workstreams ws ON ws.workstream_id = e.workstream_id AND ws.is_current = 1
		WHERE es.session_id = ? AND e.lifecycle_status <> 'superseded'
	`, func(stmt *sqlite3.Stmt) (epScopeRow, error) {
		return epScopeRow{
			epRepo: stmt.ColumnText(0),
			epWt:   stmt.ColumnText(1),
			epTask: stmt.ColumnText(2),
			wsRepo: stmt.ColumnText(3),
			wsWt:   stmt.ColumnText(4),
		}, nil
	}, sessionID)
	if err != nil {
		return false, err
	}
	for _, row := range epRows {
		if ok, sErr := r.IsScopeReadable(row.epRepo, row.epWt, row.epTask); sErr != nil || !ok {
			return ok, sErr
		}
		if ok, sErr := r.IsScopeReadable(row.wsRepo, row.wsWt, ""); sErr != nil || !ok {
			return ok, sErr
		}
	}

	return r.checkSourceRecordsReadableWhere(
		`source_session_ref = ? AND (repository_id IS NOT NULL OR worktree_id IS NOT NULL OR task_id IS NOT NULL)`,
		sessionID,
	)
}

func (r *ReadTx) checkSessionsReadableWhere(whereSQL string, args ...any) (bool, error) {
	type sessRow struct {
		resRepo, resWt, prospRepo, prospWt, decision string
	}
	rows, err := sqliteutil.QueryAll(r.conn, `
		SELECT COALESCE(resolved_repository_id, ''), COALESCE(resolved_worktree_id, ''),
		       COALESCE(prospective_repository_id, ''), COALESCE(prospective_worktree_id, ''),
		       COALESCE(access_decision, '')
		FROM sessions
		WHERE `+whereSQL,
		func(stmt *sqlite3.Stmt) (sessRow, error) {
			return sessRow{
				resRepo:   stmt.ColumnText(0),
				resWt:     stmt.ColumnText(1),
				prospRepo: stmt.ColumnText(2),
				prospWt:   stmt.ColumnText(3),
				decision:  stmt.ColumnText(4),
			}, nil
		}, args...)
	if err != nil {
		return false, err
	}
	for _, row := range rows {
		if row.decision == "revoked" {
			return false, nil
		}
		if ok, sErr := r.IsScopeReadable(row.resRepo, row.resWt, ""); sErr != nil || !ok {
			return ok, sErr
		}
		if ok, sErr := r.IsScopeReadable(row.prospRepo, row.prospWt, ""); sErr != nil || !ok {
			return ok, sErr
		}
	}
	return true, nil
}

func (r *ReadTx) checkSourceRecordsReadableWhere(whereSQL string, args ...any) (bool, error) {
	type scopeRow struct {
		repoID, wtID, taskID string
	}
	rows, err := sqliteutil.QueryAll(r.conn, `
		SELECT DISTINCT COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM source_records
		WHERE `+whereSQL,
		func(stmt *sqlite3.Stmt) (scopeRow, error) {
			return scopeRow{
				repoID: stmt.ColumnText(0),
				wtID:   stmt.ColumnText(1),
				taskID: stmt.ColumnText(2),
			}, nil
		}, args...)
	if err != nil {
		return false, err
	}
	for _, row := range rows {
		if ok, sErr := r.IsScopeReadable(row.repoID, row.wtID, row.taskID); sErr != nil || !ok {
			return ok, sErr
		}
	}
	return true, nil
}

// ============================================================================
// Daemon, Importer & Integrity Store Queries
// ============================================================================

// ListActiveAdmittedWorktrees returns active current worktrees with non-NULL
// current_path belonging to non-purged, non-disabled, non-revoked repositories.
// When worktreeID is non-empty, results are filtered to that single worktree.
func (r *ReadTx) ListActiveAdmittedWorktrees(worktreeID string) ([]AdmittedWorktree, error) {
	q := `
		SELECT w.repository_id, w.worktree_id, w.current_path
		FROM worktrees w
		JOIN repositories r ON r.repository_id = w.repository_id
		LEFT JOIN scope_purges sp ON sp.repository_id = r.repository_id
		WHERE w.is_current = 1 AND w.lifecycle = 'active'
		  AND w.current_path IS NOT NULL
		  AND r.user_disabled = 0 AND r.trust_revoked = 0
		  AND sp.repository_id IS NULL
	`
	var args []any
	if worktreeID != "" {
		q += ` AND w.worktree_id = ?`
		args = append(args, worktreeID)
	}
	q += ` ORDER BY w.worktree_id ASC`
	return sqliteutil.QueryAll(r.conn, q, func(stmt *sqlite3.Stmt) (AdmittedWorktree, error) {
		return AdmittedWorktree{
			RepositoryID: stmt.ColumnText(0),
			WorktreeID:   stmt.ColumnText(1),
			CurrentPath:  stmt.ColumnText(2),
		}, nil
	}, args...)
}

// GetGovernanceAuditByRequestID fetches a governance_audit_events row by request_id.
func (r *ReadTx) GetGovernanceAuditByRequestID(requestID string) (*GovernanceAuditEvent, error) {
	if requestID == "" {
		return nil, ErrNotFound
	}
	ev, err := sqliteutil.QueryOne(r.conn, `
		SELECT audit_id, request_id, actor, action, target_kind, target_id,
		       review_digest, occurred_at_us, updated_seq, payload_json
		FROM governance_audit_events
		WHERE request_id = ?
	`, func(stmt *sqlite3.Stmt) (GovernanceAuditEvent, error) {
		return scanGovernanceAuditEvent(stmt), nil
	}, requestID)
	if err != nil {
		return nil, mapQueryOneErr(err)
	}
	return &ev, nil
}

// ResolveSessionSourceKeys returns sorted distinct source_keys matching
// source_key == idOrKey OR session_id == idOrKey.
func (r *ReadTx) ResolveSessionSourceKeys(idOrKey string) ([]string, error) {
	if idOrKey == "" {
		return []string{}, nil
	}
	return sqliteutil.QueryAll(r.conn, `
		SELECT source_key FROM sessions
		WHERE source_key = ? OR session_id = ?
		ORDER BY source_key ASC
	`, func(stmt *sqlite3.Stmt) (string, error) {
		return stmt.ColumnText(0), nil
	}, idOrKey, idOrKey)
}

// ListAllSessions returns every row in sessions (including source_missing = 1)
// ordered by source_key ASC.
func (r *ReadTx) ListAllSessions() ([]Session, error) {
	return sqliteutil.QueryAll(r.conn, `
		SELECT source_key, session_id, source_instance_id, revision, source_path, source_format,
		       source_revision, source_fingerprint, host, model_profile, title,
		       is_subagent, source_missing, metadata_state, body_state, access_decision,
		       workspace_resolution_kind, workspace_hint, resolved_repository_id, resolved_worktree_id,
		       prospective_repository_id, prospective_worktree_id, prospective_origin_closed,
		       file_size, file_mtime_us, started_at_us, ended_at_us, updated_at_us, updated_seq, metadata_json
		FROM sessions
		ORDER BY source_key ASC
	`, func(stmt *sqlite3.Stmt) (Session, error) { return scanSession(stmt), nil })
}

// GetSessionByPath fetches the session row matching (source_format, source_path).
func (r *ReadTx) GetSessionByPath(sourceFormat, sourcePath string) (*Session, error) {
	if sourceFormat == "" || sourcePath == "" {
		return nil, ErrNotFound
	}
	s, err := sqliteutil.QueryOne(r.conn, `
		SELECT source_key, session_id, source_instance_id, revision, source_path, source_format,
		       source_revision, source_fingerprint, host, model_profile, title,
		       is_subagent, source_missing, metadata_state, body_state, access_decision,
		       workspace_resolution_kind, workspace_hint, resolved_repository_id, resolved_worktree_id,
		       prospective_repository_id, prospective_worktree_id, prospective_origin_closed,
		       file_size, file_mtime_us, started_at_us, ended_at_us, updated_at_us, updated_seq, metadata_json
		FROM sessions
		WHERE source_format = ? AND source_path = ?
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (Session, error) { return scanSession(stmt), nil }, sourceFormat, sourcePath)
	if err != nil {
		return nil, mapQueryOneErr(err)
	}
	return &s, nil
}

// GetCapabilityInventory fetches a single capability_inventories row by job_id.
func (r *ReadTx) GetCapabilityInventory(jobID string) (*CapabilityInventory, error) {
	if jobID == "" {
		return nil, ErrNotFound
	}
	inv, err := sqliteutil.QueryOne(r.conn, `
		SELECT job_id, repository_id, worktree_id, cwd, repository_revision,
		       snapshot_cas_ref, recorded_at_us, updated_seq, payload_json
		FROM capability_inventories
		WHERE job_id = ?
	`, func(stmt *sqlite3.Stmt) (CapabilityInventory, error) {
		return CapabilityInventory{
			JobID:              stmt.ColumnText(0),
			RepositoryID:       stmt.ColumnText(1),
			WorktreeID:         stmt.ColumnText(2),
			Cwd:                stmt.ColumnText(3),
			RepositoryRevision: stmt.ColumnInt64(4),
			SnapshotCasRef:     stmt.ColumnText(5),
			RecordedAtUS:       stmt.ColumnInt64(6),
			UpdatedSeq:         stmt.ColumnInt64(7),
			PayloadJSON:        stmt.ColumnText(8),
		}, nil
	}, jobID)
	if err != nil {
		return nil, mapQueryOneErr(err)
	}
	return &inv, nil
}

// ListQueuedJobsByKind returns queued jobs of kind eligible at nowUS ordered by
// (priority ASC, COALESCE(backoff_until_us, 0) ASC, updated_seq ASC, job_id ASC).
func (r *ReadTx) ListQueuedJobsByKind(kind string, nowUS int64, limit int) ([]Job, error) {
	if kind == "" {
		return []Job{}, nil
	}
	if limit <= 0 {
		limit = 64
	}
	return sqliteutil.QueryAll(r.conn, `
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE kind = ? AND state = 'queued' AND (backoff_until_us IS NULL OR backoff_until_us <= ?)
		ORDER BY priority ASC, COALESCE(backoff_until_us, 0) ASC, updated_seq ASC, job_id ASC
		LIMIT ?
	`, func(stmt *sqlite3.Stmt) (Job, error) { return scanJob(stmt), nil }, kind, nowUS, int64(limit))
}

// VerifyStoreIntegrity runs PRAGMA integrity_check, PRAGMA foreign_key_check,
// and CheckFTSParity within r's read transaction, returning ErrStoreCorrupt on
// any violation.
func (r *ReadTx) VerifyStoreIntegrity() error {
	rows, err := sqliteutil.QueryAll(r.conn, `PRAGMA integrity_check`,
		func(stmt *sqlite3.Stmt) (string, error) { return stmt.ColumnText(0), nil })
	if err != nil {
		return err
	}
	if len(rows) != 1 || rows[0] != "ok" {
		return fmt.Errorf("%w: integrity_check returned %v", ErrStoreCorrupt, rows)
	}

	fkViolation := false
	if err := sqliteutil.ForEach(r.conn, `PRAGMA foreign_key_check`, func(*sqlite3.Stmt) error {
		fkViolation = true
		return nil
	}); err != nil {
		return err
	}
	if fkViolation {
		return fmt.Errorf("%w: foreign_key_check detected violations", ErrStoreCorrupt)
	}

	docsCount, ftsCount, ok, err := r.CheckFTSParity()
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: FTS5 parity mismatch docs=%d fts=%d", ErrStoreCorrupt, docsCount, ftsCount)
	}
	return nil
}
