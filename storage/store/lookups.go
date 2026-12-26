package store

import (
	"fmt"

	"evertrace/storage/sqlite"
	"github.com/ncruces/go-sqlite3"
)

type AdmittedWorktree struct {
	RepositoryID string
	WorktreeID   string
	CurrentPath  string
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

func (r *ReadTx) GetAtomByRef(revOrID string) (*Atom, error) {
	if revOrID == "" {
		return nil, ErrNotFound
	}
	a, err := queryOne(r.conn, `
		SELECT revision_id, atom_id, is_current, parent_revision_id, kind, scope_kind,
		       repository_id, worktree_id, task_id, lifecycle_status, epistemic_status,
		       authority, support_state, subject, predicate, text,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM atoms
		WHERE revision_id = ? OR (atom_id = ? AND is_current = 1)
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (Atom, error) { return scanAtom(stmt), nil }, revOrID, revOrID)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (r *ReadTx) GetProcedureByRef(revOrID string) (*Procedure, error) {
	if revOrID == "" {
		return nil, ErrNotFound
	}
	p, err := queryOne(r.conn, `
		SELECT revision_id, procedure_id, is_current, scope_kind, repository_id, worktree_id,
		       publication_state, support_state, title, summary,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM procedures
		WHERE revision_id = ? OR (procedure_id = ? AND is_current = 1)
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (Procedure, error) { return scanProcedure(stmt), nil }, revOrID, revOrID)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (r *ReadTx) GetWorkEpisodeByRef(revOrID string) (*WorkEpisode, error) {
	if revOrID == "" {
		return nil, ErrNotFound
	}
	ep, err := queryOne(r.conn, `
		SELECT revision_id, episode_id, is_current, task_id, workstream_id, repository_id, worktree_id,
		       lifecycle_status, boundary_status, source_watermark, semantic_watermark,
		       has_open_loops, open_loop_count, actionable, started_at_us, ended_at_us,
		       occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM work_episodes
		WHERE revision_id = ? OR (episode_id = ? AND is_current = 1)
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (WorkEpisode, error) { return scanWorkEpisode(stmt), nil }, revOrID, revOrID)
	if err != nil {
		return nil, err
	}
	return &ep, nil
}

func (r *ReadTx) GetSemanticDigestByID(digestID string) (*SemanticDigest, error) {
	if digestID == "" {
		return nil, ErrNotFound
	}
	d, err := queryOne(r.conn, `
		SELECT semantic_digest_id, episode_id, source_instance_id, status, trigger_kind,
		       from_watermark, to_watermark, repository_id, worktree_id, task_id,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM semantic_digests
		WHERE semantic_digest_id = ?
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (SemanticDigest, error) { return scanSemanticDigest(stmt), nil }, digestID)
	if err != nil {
		return nil, err
	}
	return &d, nil
}

func (r *ReadTx) GetProposalByRef(revOrID string) (*Proposal, error) {
	if revOrID == "" {
		return nil, ErrNotFound
	}
	p, err := queryOne(r.conn, `
		SELECT proposal_revision_id, proposal_id, is_current, target_kind, target_id,
		       base_revision_id, operation, status, created_by, acceptance_authority,
		       review_reason, scope_kind, repository_id, worktree_id, task_id,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM proposals
		WHERE proposal_revision_id = ? OR (proposal_id = ? AND is_current = 1)
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (Proposal, error) { return scanProposal(stmt), nil }, revOrID, revOrID)
	if err != nil {
		return nil, err
	}
	return &p, nil
}

func (r *ReadTx) GetCoreMembershipByRef(revOrID string) (*CoreMembership, error) {
	if revOrID == "" {
		return nil, ErrNotFound
	}
	cm, err := queryOne(r.conn, `
		SELECT membership_revision_id, core_membership_id, is_current, scope_kind, repository_id,
		       atom_revision_id, support_contract_ref, active,
		       occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM core_memberships
		WHERE membership_revision_id = ? OR (core_membership_id = ? AND is_current = 1)
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (CoreMembership, error) { return scanCoreMembership(stmt), nil }, revOrID, revOrID)
	if err != nil {
		return nil, err
	}
	return &cm, nil
}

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
	rec, err := queryOne(r.conn, `
		SELECT `+sourceRecordSelectCols+`
		FROM source_records
		WHERE source_observation_id = ? OR source_receipt_id = ?
		   OR source_observation_id = ? OR source_receipt_id = ?
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (SourceRecord, error) { return ScanSourceRecord(stmt), nil }, ref, ref, rev, rev)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (r *ReadTx) ListProcedureNegativesByRevision(procRevID string, limit int) ([]ProcedureNegativeEvidence, error) {
	if procRevID == "" {
		return []ProcedureNegativeEvidence{}, nil
	}
	if limit <= 0 {
		limit = 16
	}
	return queryAll(r.conn, `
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

func (r *ReadTx) GetNegativeEvidenceByRef(id string) (*ProcedureNegativeEvidence, error) {
	if id == "" {
		return nil, ErrNotFound
	}
	row, err := queryOne(r.conn, `
		SELECT negative_evidence_id, procedure_revision_id, task_id, repository_id, worktree_id,
		       level, review_status, latest_review_id, updated_seq, payload_json, latest_review_json
		FROM procedure_negative_evidence
		WHERE negative_evidence_id = ? OR latest_review_id = ?
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (ProcedureNegativeEvidence, error) {
		return scanProcedureNegativeEvidence(stmt), nil
	}, id, id)
	if err != nil {
		return nil, err
	}
	return &row, nil
}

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
	return sqlite.QueryAll(r.conn, q, func(stmt *sqlite3.Stmt) (AdmittedWorktree, error) {
		return AdmittedWorktree{
			RepositoryID: stmt.ColumnText(0),
			WorktreeID:   stmt.ColumnText(1),
			CurrentPath:  stmt.ColumnText(2),
		}, nil
	}, args...)
}

func (r *ReadTx) GetGovernanceAuditByRequestID(requestID string) (*GovernanceAuditEvent, error) {
	if requestID == "" {
		return nil, ErrNotFound
	}
	ev, err := queryOne(r.conn, `
		SELECT audit_id, request_id, actor, action, target_kind, target_id,
		       review_digest, occurred_at_us, updated_seq, payload_json
		FROM governance_audit_events
		WHERE request_id = ?
	`, func(stmt *sqlite3.Stmt) (GovernanceAuditEvent, error) {
		return scanGovernanceAuditEvent(stmt), nil
	}, requestID)
	if err != nil {
		return nil, err
	}
	return &ev, nil
}

func (r *ReadTx) ResolveSessionSourceKeys(idOrKey string) ([]string, error) {
	if idOrKey == "" {
		return []string{}, nil
	}
	return sqlite.QueryAll(r.conn, `
		SELECT source_key FROM sessions
		WHERE source_key = ? OR session_id = ?
		ORDER BY source_key ASC
	`, func(stmt *sqlite3.Stmt) (string, error) {
		return stmt.ColumnText(0), nil
	}, idOrKey, idOrKey)
}

func (r *ReadTx) ListAllSessions() ([]Session, error) {
	return sqlite.QueryAll(r.conn, `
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

func (r *ReadTx) GetSessionByPath(sourceFormat, sourcePath string) (*Session, error) {
	if sourceFormat == "" || sourcePath == "" {
		return nil, ErrNotFound
	}
	s, err := queryOne(r.conn, `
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
		return nil, err
	}
	return &s, nil
}

func (r *ReadTx) GetCapabilityInventory(jobID string) (*CapabilityInventory, error) {
	if jobID == "" {
		return nil, ErrNotFound
	}
	inv, err := queryOne(r.conn, `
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
		return nil, err
	}
	return &inv, nil
}

func (r *ReadTx) ListQueuedJobsByKind(kind string, nowUS int64, limit int) ([]Job, error) {
	if kind == "" {
		return []Job{}, nil
	}
	if limit <= 0 {
		limit = 64
	}
	return sqlite.QueryAll(r.conn, `
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE kind = ? AND state = 'queued' AND (backoff_until_us IS NULL OR backoff_until_us <= ?)
		ORDER BY priority ASC, COALESCE(backoff_until_us, 0) ASC, updated_seq ASC, job_id ASC
		LIMIT ?
	`, func(stmt *sqlite3.Stmt) (Job, error) { return scanJob(stmt), nil }, kind, nowUS, int64(limit))
}

func (r *ReadTx) VerifyStoreIntegrity() error {
	rows, err := sqlite.QueryAll(r.conn, `PRAGMA integrity_check`,
		func(stmt *sqlite3.Stmt) (string, error) { return stmt.ColumnText(0), nil })
	if err != nil {
		return err
	}
	if len(rows) != 1 || rows[0] != "ok" {
		return fmt.Errorf("%w: integrity_check returned %v", ErrStoreCorrupt, rows)
	}

	fkViolation := false
	if err := sqlite.ForEach(r.conn, `PRAGMA foreign_key_check`, func(*sqlite3.Stmt) error {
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
