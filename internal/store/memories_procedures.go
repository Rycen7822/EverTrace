package store

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/ncruces/go-sqlite3"
)

// ============================================================================
// semantic_digests & derivation_runs
// ============================================================================

func (tx *Tx) UpsertSemanticDigest(d SemanticDigest) error {
	if d.SemanticDigestID == "" {
		return fmt.Errorf("%w: semantic_digest requires semantic_digest_id", ErrInvalidInput)
	}
	seq := d.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO semantic_digests (
			semantic_digest_id, episode_id, source_instance_id, status, trigger_kind,
			from_watermark, to_watermark, repository_id, worktree_id, task_id,
			created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(semantic_digest_id) DO UPDATE SET
			episode_id         = excluded.episode_id,
			source_instance_id = excluded.source_instance_id,
			status             = excluded.status,
			trigger_kind       = excluded.trigger_kind,
			from_watermark     = excluded.from_watermark,
			to_watermark       = excluded.to_watermark,
			repository_id      = excluded.repository_id,
			worktree_id        = excluded.worktree_id,
			task_id            = excluded.task_id,
			occurred_at_us     = excluded.occurred_at_us,
			ingested_at_us     = excluded.ingested_at_us,
			updated_seq        = excluded.updated_seq,
			payload_json       = excluded.payload_json
	`, d.SemanticDigestID, d.EpisodeID, d.SourceInstanceID, d.Status, d.TriggerKind,
		d.FromWatermark, d.ToWatermark, d.RepositoryID, d.WorktreeID, d.TaskID,
		d.CreatedAtUS, d.OccurredAtUS, d.IngestedAtUS, seq, d.PayloadJSON)
}

func scanSemanticDigest(stmt *sqlite3.Stmt) SemanticDigest {
	return SemanticDigest{
		SemanticDigestID: stmt.ColumnText(0),
		EpisodeID:        scanNullText(stmt, 1),
		SourceInstanceID: scanNullText(stmt, 2),
		Status:           stmt.ColumnText(3),
		TriggerKind:      stmt.ColumnText(4),
		FromWatermark:    stmt.ColumnInt64(5),
		ToWatermark:      stmt.ColumnInt64(6),
		RepositoryID:     scanNullText(stmt, 7),
		WorktreeID:       scanNullText(stmt, 8),
		TaskID:           scanNullText(stmt, 9),
		CreatedAtUS:      stmt.ColumnInt64(10),
		OccurredAtUS:     stmt.ColumnInt64(11),
		IngestedAtUS:     stmt.ColumnInt64(12),
		UpdatedSeq:       stmt.ColumnInt64(13),
		PayloadJSON:      stmt.ColumnText(14),
	}
}

func (tx *Tx) UpsertDerivationRun(run DerivationRun) error {
	if run.DerivationRunID == "" {
		return fmt.Errorf("%w: derivation_run requires derivation_run_id", ErrInvalidInput)
	}
	seq := run.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO derivation_runs (
			derivation_run_id, episode_id, episode_revision_id, to_watermark, status,
			fingerprint, created_at_us, updated_seq, usage_json, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(derivation_run_id) DO UPDATE SET
			status       = excluded.status,
			fingerprint  = excluded.fingerprint,
			updated_seq  = excluded.updated_seq,
			usage_json   = excluded.usage_json,
			payload_json = excluded.payload_json
	`, run.DerivationRunID, run.EpisodeID, run.EpisodeRevisionID, run.ToWatermark, run.Status,
		run.Fingerprint, run.CreatedAtUS, seq, run.UsageJSON, run.PayloadJSON)
}

// ============================================================================
// atoms, procedures, procedure_state_events, usages, negative_evidence
// ============================================================================

func (tx *Tx) UpsertAtom(a Atom) error {
	if a.RevisionID == "" || a.AtomID == "" {
		return fmt.Errorf("%w: atom requires revision_id and atom_id", ErrInvalidInput)
	}
	seq := a.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if a.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE atoms SET is_current = 0 WHERE atom_id = ? AND revision_id <> ? AND is_current = 1`,
			a.AtomID, a.RevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO atoms (
			revision_id, atom_id, is_current, parent_revision_id, kind, scope_kind,
			repository_id, worktree_id, task_id, lifecycle_status, epistemic_status,
			authority, support_state, subject, predicate, text,
			created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(revision_id) DO UPDATE SET
			is_current       = excluded.is_current,
			lifecycle_status = excluded.lifecycle_status,
			epistemic_status = excluded.epistemic_status,
			authority        = excluded.authority,
			support_state    = excluded.support_state,
			subject          = excluded.subject,
			predicate        = excluded.predicate,
			text             = excluded.text,
			occurred_at_us   = excluded.occurred_at_us,
			ingested_at_us   = excluded.ingested_at_us,
			updated_seq      = excluded.updated_seq,
			payload_json     = excluded.payload_json
	`, a.RevisionID, a.AtomID, a.IsCurrent, a.ParentRevisionID, a.Kind, a.ScopeKind,
		a.RepositoryID, a.WorktreeID, a.TaskID, a.LifecycleStatus, a.EpistemicStatus,
		a.Authority, a.SupportState, a.Subject, a.Predicate, a.Text,
		a.CreatedAtUS, a.OccurredAtUS, a.IngestedAtUS, seq, a.PayloadJSON)
}

func (r *ReadTx) GetCurrentAtom(atomID string) (*Atom, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT revision_id, atom_id, is_current, parent_revision_id, kind, scope_kind,
		       repository_id, worktree_id, task_id, lifecycle_status, epistemic_status,
		       authority, support_state, subject, predicate, text,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM atoms WHERE atom_id = ? AND is_current = 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, atomID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	a := scanAtom(stmt)
	return &a, nil
}

func scanAtom(stmt *sqlite3.Stmt) Atom {
	return Atom{
		RevisionID:       stmt.ColumnText(0),
		AtomID:           stmt.ColumnText(1),
		IsCurrent:        scanBool(stmt, 2),
		ParentRevisionID: scanNullText(stmt, 3),
		Kind:             stmt.ColumnText(4),
		ScopeKind:        stmt.ColumnText(5),
		RepositoryID:     scanNullText(stmt, 6),
		WorktreeID:       scanNullText(stmt, 7),
		TaskID:           scanNullText(stmt, 8),
		LifecycleStatus:  stmt.ColumnText(9),
		EpistemicStatus:  stmt.ColumnText(10),
		Authority:        stmt.ColumnText(11),
		SupportState:     scanNullText(stmt, 12),
		Subject:          stmt.ColumnText(13),
		Predicate:        stmt.ColumnText(14),
		Text:             stmt.ColumnText(15),
		CreatedAtUS:      stmt.ColumnInt64(16),
		OccurredAtUS:     stmt.ColumnInt64(17),
		IngestedAtUS:     stmt.ColumnInt64(18),
		UpdatedSeq:       stmt.ColumnInt64(19),
		PayloadJSON:      stmt.ColumnText(20),
	}
}

func (tx *Tx) UpsertProcedure(p Procedure) error {
	if p.RevisionID == "" || p.ProcedureID == "" {
		return fmt.Errorf("%w: procedure requires revision_id and procedure_id", ErrInvalidInput)
	}
	seq := p.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if p.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE procedures SET is_current = 0 WHERE procedure_id = ? AND revision_id <> ? AND is_current = 1`,
			p.ProcedureID, p.RevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO procedures (
			revision_id, procedure_id, is_current, scope_kind, repository_id, worktree_id,
			publication_state, support_state, title, summary,
			created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(revision_id) DO UPDATE SET
			is_current        = excluded.is_current,
			publication_state = excluded.publication_state,
			support_state     = excluded.support_state,
			title             = excluded.title,
			summary           = excluded.summary,
			occurred_at_us    = excluded.occurred_at_us,
			ingested_at_us    = excluded.ingested_at_us,
			updated_seq       = excluded.updated_seq,
			payload_json      = excluded.payload_json
	`, p.RevisionID, p.ProcedureID, p.IsCurrent, p.ScopeKind, p.RepositoryID, p.WorktreeID,
		p.PublicationState, p.SupportState, p.Title, p.Summary,
		p.CreatedAtUS, p.OccurredAtUS, p.IngestedAtUS, seq, p.PayloadJSON)
}

func (r *ReadTx) GetCurrentProcedure(procedureID string) (*Procedure, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT revision_id, procedure_id, is_current, scope_kind, repository_id, worktree_id,
		       publication_state, support_state, title, summary,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM procedures WHERE procedure_id = ? AND is_current = 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, procedureID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	p := scanProcedure(stmt)
	return &p, nil
}

func scanProcedure(stmt *sqlite3.Stmt) Procedure {
	return Procedure{
		RevisionID:       stmt.ColumnText(0),
		ProcedureID:      stmt.ColumnText(1),
		IsCurrent:        scanBool(stmt, 2),
		ScopeKind:        stmt.ColumnText(3),
		RepositoryID:     scanNullText(stmt, 4),
		WorktreeID:       scanNullText(stmt, 5),
		PublicationState: stmt.ColumnText(6),
		SupportState:     scanNullText(stmt, 7),
		Title:            stmt.ColumnText(8),
		Summary:          stmt.ColumnText(9),
		CreatedAtUS:      stmt.ColumnInt64(10),
		OccurredAtUS:     stmt.ColumnInt64(11),
		IngestedAtUS:     stmt.ColumnInt64(12),
		UpdatedSeq:       stmt.ColumnInt64(13),
		PayloadJSON:      stmt.ColumnText(14),
	}
}

func (tx *Tx) UpsertProcedureStateEvent(ev ProcedureStateEvent) error {
	seq := ev.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if ev.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE procedure_state_events SET is_current = 0 WHERE procedure_revision_id = ? AND state_event_id <> ? AND is_current = 1`,
			ev.ProcedureRevisionID, ev.StateEventID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO procedure_state_events (
			state_event_id, procedure_revision_id, from_state, to_state, reason,
			resume_state, is_current, created_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(state_event_id) DO UPDATE SET
			is_current   = excluded.is_current,
			updated_seq  = excluded.updated_seq,
			payload_json = excluded.payload_json
	`, ev.StateEventID, ev.ProcedureRevisionID, ev.FromState, ev.ToState, ev.Reason,
		ev.ResumeState, ev.IsCurrent, ev.CreatedAtUS, seq, ev.PayloadJSON)
}

func (tx *Tx) UpsertProcedureUsage(u ProcedureUsage) error {
	seq := u.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if u.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE procedure_usages SET is_current = 0 WHERE procedure_usage_id = ? AND usage_revision_id <> ? AND is_current = 1`,
			u.ProcedureUsageID, u.UsageRevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO procedure_usages (
			usage_revision_id, procedure_usage_id, procedure_revision_id, is_current,
			task_id, workstream_id, repository_id, worktree_id, outcome_supported, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(usage_revision_id) DO UPDATE SET
			is_current        = excluded.is_current,
			outcome_supported = excluded.outcome_supported,
			updated_seq       = excluded.updated_seq,
			payload_json      = excluded.payload_json
	`, u.UsageRevisionID, u.ProcedureUsageID, u.ProcedureRevisionID, u.IsCurrent,
		u.TaskID, u.WorkstreamID, u.RepositoryID, u.WorktreeID, u.OutcomeSupported, seq, u.PayloadJSON)
}

// ListProcedureUsageRefs (Query #13): newest-first ORDER BY usage_revision_id DESC
// with cursor `after` (`usage_revision_id < ?`), bounded default 128.
func (r *ReadTx) ListProcedureUsageRefs(procedureRevisionID, afterUsageRevisionID string, limit int) ([]ProcedureUsage, bool, error) {
	if procedureRevisionID == "" {
		return nil, false, fmt.Errorf("%w: empty procedure_revision_id", ErrInvalidInput)
	}
	if limit <= 0 || limit > 128 {
		limit = 128
	}
	conds := []string{`procedure_revision_id = ?`}
	args := []any{procedureRevisionID}
	if afterUsageRevisionID != "" {
		conds = append(conds, `usage_revision_id < ?`)
		args = append(args, afterUsageRevisionID)
	}
	args = append(args, int64(limit+1))
	stmt, _, err := r.conn.Prepare(`
		SELECT usage_revision_id, procedure_usage_id, procedure_revision_id, is_current,
		       task_id, workstream_id, repository_id, worktree_id, outcome_supported, updated_seq, payload_json
		FROM procedure_usages
		WHERE ` + strings.Join(conds, ` AND `) + `
		ORDER BY usage_revision_id DESC
		LIMIT ?
	`)
	if err != nil {
		return nil, false, err
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, args); err != nil {
		return nil, false, err
	}
	out := make([]ProcedureUsage, 0)
	for stmt.Step() {
		out = append(out, ProcedureUsage{
			UsageRevisionID:     stmt.ColumnText(0),
			ProcedureUsageID:    stmt.ColumnText(1),
			ProcedureRevisionID: stmt.ColumnText(2),
			IsCurrent:           scanBool(stmt, 3),
			TaskID:              stmt.ColumnText(4),
			WorkstreamID:        stmt.ColumnText(5),
			RepositoryID:        scanNullText(stmt, 6),
			WorktreeID:          scanNullText(stmt, 7),
			OutcomeSupported:    stmt.ColumnText(8),
			UpdatedSeq:          stmt.ColumnInt64(9),
			PayloadJSON:         stmt.ColumnText(10),
		})
	}
	if err := stmt.Err(); err != nil {
		return nil, false, err
	}
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

func (tx *Tx) UpsertProcedureNegativeEvidence(neg ProcedureNegativeEvidence) error {
	seq := neg.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if neg.ReviewStatus == "" {
		neg.ReviewStatus = "pending"
	}
	return execSQL(tx.conn, `
		INSERT INTO procedure_negative_evidence (
			negative_evidence_id, procedure_revision_id, task_id, repository_id, worktree_id,
			level, review_status, latest_review_id, updated_seq, payload_json, latest_review_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(negative_evidence_id) DO UPDATE SET
			review_status      = excluded.review_status,
			latest_review_id   = excluded.latest_review_id,
			updated_seq        = excluded.updated_seq,
			payload_json       = excluded.payload_json,
			latest_review_json = excluded.latest_review_json
	`, neg.NegativeEvidenceID, neg.ProcedureRevisionID, neg.TaskID, neg.RepositoryID, neg.WorktreeID,
		neg.Level, neg.ReviewStatus, neg.LatestReviewID, seq, neg.PayloadJSON, neg.LatestReviewJSON)
}

// ============================================================================
// proposals, core_memberships, support_contracts, governance_audit_events, relations
// ============================================================================

func (tx *Tx) UpsertProposal(p Proposal) error {
	if p.ProposalRevisionID == "" || p.ProposalID == "" {
		return fmt.Errorf("%w: proposal requires proposal_revision_id and proposal_id", ErrInvalidInput)
	}
	seq := p.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if p.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE proposals SET is_current = 0 WHERE proposal_id = ? AND proposal_revision_id <> ? AND is_current = 1`,
			p.ProposalID, p.ProposalRevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO proposals (
			proposal_revision_id, proposal_id, is_current, target_kind, target_id,
			base_revision_id, operation, status, created_by, acceptance_authority,
			review_reason, scope_kind, repository_id, worktree_id, task_id,
			created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(proposal_revision_id) DO UPDATE SET
			is_current           = excluded.is_current,
			target_id            = excluded.target_id,
			status               = excluded.status,
			acceptance_authority = excluded.acceptance_authority,
			review_reason        = excluded.review_reason,
			occurred_at_us       = excluded.occurred_at_us,
			ingested_at_us       = excluded.ingested_at_us,
			updated_seq          = excluded.updated_seq,
			payload_json         = excluded.payload_json
	`, p.ProposalRevisionID, p.ProposalID, p.IsCurrent, p.TargetKind, p.TargetID,
		p.BaseRevisionID, p.Operation, p.Status, p.CreatedBy, p.AcceptanceAuthority,
		p.ReviewReason, p.ScopeKind, p.RepositoryID, p.WorktreeID, p.TaskID,
		p.CreatedAtUS, p.OccurredAtUS, p.IngestedAtUS, seq, p.PayloadJSON)
}

func scanProposal(stmt *sqlite3.Stmt) Proposal {
	return Proposal{
		ProposalRevisionID:  stmt.ColumnText(0),
		ProposalID:          stmt.ColumnText(1),
		IsCurrent:           scanBool(stmt, 2),
		TargetKind:          stmt.ColumnText(3),
		TargetID:            scanNullText(stmt, 4),
		BaseRevisionID:      scanNullText(stmt, 5),
		Operation:           stmt.ColumnText(6),
		Status:              stmt.ColumnText(7),
		CreatedBy:           stmt.ColumnText(8),
		AcceptanceAuthority: scanNullText(stmt, 9),
		ReviewReason:        scanNullText(stmt, 10),
		ScopeKind:           scanNullText(stmt, 11),
		RepositoryID:        scanNullText(stmt, 12),
		WorktreeID:          scanNullText(stmt, 13),
		TaskID:              scanNullText(stmt, 14),
		CreatedAtUS:         stmt.ColumnInt64(15),
		OccurredAtUS:        stmt.ColumnInt64(16),
		IngestedAtUS:        stmt.ColumnInt64(17),
		UpdatedSeq:          stmt.ColumnInt64(18),
		PayloadJSON:         stmt.ColumnText(19),
	}
}

// ListAutomaticAcceptanceRefs (Query #12): newest-first ORDER BY proposal_revision_id DESC
// filtered to status='accepted' AND acceptance_authority IN
// ('core_automatic', 'objective_evidence', 'deep_dream_descriptive'),
// excluding scope-purged, user-disabled, trust-revoked repos (direct, via worktree,
// or via the 6-table task closure) and deleted targets.
func (r *ReadTx) ListAutomaticAcceptanceRefs(afterProposalRevID string, limit int) ([]Proposal, bool, error) {
	if limit <= 0 || limit > 64 {
		limit = 64
	}
	baseConds := []string{
		`p.status = 'accepted'`,
		`p.acceptance_authority IN ('core_automatic', 'objective_evidence', 'deep_dream_descriptive')`,
		repoReadableCond("p.repository_id"),
		worktreeReadableCond("p.worktree_id"),
		`(p.target_id IS NULL OR NOT EXISTS (` +
			`SELECT 1 FROM object_deletions od WHERE od.target_kind = p.target_kind AND od.target_id = p.target_id` +
			`))`,
	}
	batchSize := limit + 1
	cursor := afterProposalRevID
	taskCache := make(map[string]bool)
	out := make([]Proposal, 0, batchSize)

	for len(out) < batchSize {
		conds := append([]string(nil), baseConds...)
		var args []any
		if cursor != "" {
			conds = append(conds, `p.proposal_revision_id < ?`)
			args = append(args, cursor)
		}
		args = append(args, int64(batchSize))
		stmt, _, err := r.conn.Prepare(`
			SELECT p.proposal_revision_id, p.proposal_id, p.is_current, p.target_kind, p.target_id,
			       p.base_revision_id, p.operation, p.status, p.created_by, p.acceptance_authority,
			       p.review_reason, p.scope_kind, p.repository_id, p.worktree_id, p.task_id,
			       p.created_at_us, p.occurred_at_us, p.ingested_at_us, p.updated_seq, p.payload_json
			FROM proposals p
			WHERE ` + strings.Join(conds, ` AND `) + `
			ORDER BY p.proposal_revision_id DESC
			LIMIT ?
		`)
		if err != nil {
			return nil, false, err
		}
		if err := bindAnyArgs(stmt, args); err != nil {
			stmt.Close()
			return nil, false, err
		}
		batch := make([]Proposal, 0, batchSize)
		for stmt.Step() {
			batch = append(batch, scanProposal(stmt))
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return nil, false, stepErr
		}
		if len(batch) == 0 {
			break
		}
		for _, prop := range batch {
			ok, err := r.isMemoryPayloadReadable("proposal", prop.TaskID, prop.BaseRevisionID, prop.PayloadJSON, taskCache)
			if err != nil {
				return nil, false, err
			}
			if !ok {
				continue
			}
			out = append(out, prop)
			if len(out) >= batchSize {
				break
			}
		}
		if len(batch) < batchSize {
			break
		}
		cursor = batch[len(batch)-1].ProposalRevisionID
	}

	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

func (tx *Tx) UpsertCoreMembership(cm CoreMembership) error {
	if cm.MembershipRevisionID == "" || cm.CoreMembershipID == "" {
		return fmt.Errorf("%w: core_membership requires membership_revision_id and core_membership_id", ErrInvalidInput)
	}
	seq := cm.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if cm.IsCurrent {
		if err := execSQL(tx.conn, `UPDATE core_memberships SET is_current = 0 WHERE core_membership_id = ? AND membership_revision_id <> ? AND is_current = 1`,
			cm.CoreMembershipID, cm.MembershipRevisionID); err != nil {
			return err
		}
	}
	return execSQL(tx.conn, `
		INSERT INTO core_memberships (
			membership_revision_id, core_membership_id, is_current, scope_kind, repository_id,
			atom_revision_id, support_contract_ref, active, occurred_at_us, ingested_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(membership_revision_id) DO UPDATE SET
			is_current           = excluded.is_current,
			atom_revision_id     = excluded.atom_revision_id,
			support_contract_ref = excluded.support_contract_ref,
			active               = excluded.active,
			occurred_at_us       = excluded.occurred_at_us,
			ingested_at_us       = excluded.ingested_at_us,
			updated_seq          = excluded.updated_seq,
			payload_json         = excluded.payload_json
	`, cm.MembershipRevisionID, cm.CoreMembershipID, cm.IsCurrent, cm.ScopeKind, cm.RepositoryID,
		cm.AtomRevisionID, cm.SupportContractRef, cm.Active, cm.OccurredAtUS, cm.IngestedAtUS, seq, cm.PayloadJSON)
}

func (tx *Tx) UpsertSupportContract(sc SupportContract) error {
	if sc.SupportContractRevisionID == "" || sc.SuccessorRef == "" {
		return fmt.Errorf("%w: support_contract requires support_contract_revision_id and successor_ref", ErrInvalidInput)
	}
	seq := sc.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO support_contracts (
			support_contract_revision_id, successor_ref, current_validation_id,
			dependency_generation, validation_state, updated_seq, contract_json, validation_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(support_contract_revision_id) DO UPDATE SET
			successor_ref         = excluded.successor_ref,
			current_validation_id = excluded.current_validation_id,
			dependency_generation = excluded.dependency_generation,
			validation_state      = excluded.validation_state,
			updated_seq           = excluded.updated_seq,
			contract_json         = excluded.contract_json,
			validation_json       = excluded.validation_json
	`, sc.SupportContractRevisionID, sc.SuccessorRef, sc.CurrentValidationID,
		sc.DependencyGeneration, sc.ValidationState, seq, sc.ContractJSON, sc.ValidationJSON)
}

func (r *ReadTx) GetSupportContract(revisionID string) (*SupportContract, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT support_contract_revision_id, successor_ref, current_validation_id,
		       dependency_generation, validation_state, updated_seq, contract_json, validation_json
		FROM support_contracts WHERE support_contract_revision_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, revisionID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	sc := SupportContract{
		SupportContractRevisionID: stmt.ColumnText(0),
		SuccessorRef:              stmt.ColumnText(1),
		CurrentValidationID:       scanNullText(stmt, 2),
		DependencyGeneration:      stmt.ColumnInt64(3),
		ValidationState:           scanNullText(stmt, 4),
		UpdatedSeq:                stmt.ColumnInt64(5),
		ContractJSON:              stmt.ColumnText(6),
		ValidationJSON:            scanNullText(stmt, 7),
	}
	return &sc, nil
}

// InsertGovernanceAuditEvent records an idempotent governance audit event
// (request_id UNIQUE). Returns ErrConflict on duplicate request_id with differing payload,
// or nil (replayed=true) if identical request_id already exists.
func (tx *Tx) InsertGovernanceAuditEvent(ev GovernanceAuditEvent) (replayed bool, err error) {
	if ev.AuditID == "" || ev.RequestID == "" {
		return false, fmt.Errorf("%w: governance_audit_event requires audit_id and request_id", ErrInvalidInput)
	}
	stmt, _, err := tx.conn.Prepare(`SELECT action, target_kind, target_id, payload_json FROM governance_audit_events WHERE request_id = ?`)
	if err != nil {
		return false, err
	}
	stmt.BindText(1, ev.RequestID)
	if stmt.Step() {
		same := stmt.ColumnText(0) == ev.Action &&
			stmt.ColumnText(1) == ev.TargetKind &&
			stmt.ColumnText(2) == ev.TargetID &&
			stmt.ColumnText(3) == ev.PayloadJSON
		stmt.Close()
		if !same {
			return false, fmt.Errorf("%w: governance request_id %q payload mismatch", ErrConflict, ev.RequestID)
		}
		return true, nil
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return false, stepErr
	}

	seq := ev.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	if err := execSQL(tx.conn, `
		INSERT INTO governance_audit_events (
			audit_id, request_id, actor, action, target_kind, target_id,
			review_digest, occurred_at_us, updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, ev.AuditID, ev.RequestID, ev.Actor, ev.Action, ev.TargetKind, ev.TargetID,
		ev.ReviewDigest, ev.OccurredAtUS, seq, ev.PayloadJSON); err != nil {
		return false, err
	}
	return false, nil
}

func (tx *Tx) UpsertRelation(rel Relation) error {
	if rel.RelationKind == "" || rel.SourceID == "" || rel.TargetID == "" {
		return fmt.Errorf("%w: relation requires kind, source_id, target_id", ErrInvalidInput)
	}
	seq := rel.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO relations (relation_kind, source_id, target_id, updated_seq)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(relation_kind, source_id, target_id) DO UPDATE SET
			updated_seq = excluded.updated_seq
	`, rel.RelationKind, rel.SourceID, rel.TargetID, seq)
}

func (tx *Tx) DeleteRelation(kind, sourceID, targetID string) error {
	return execSQL(tx.conn, `DELETE FROM relations WHERE relation_kind = ? AND source_id = ? AND target_id = ?`,
		kind, sourceID, targetID)
}

func (r *ReadTx) ListOutgoingRelations(sourceID, relationKind string, limit int) ([]Relation, error) {
	if limit <= 0 {
		limit = 64
	}
	q := `SELECT relation_kind, source_id, target_id, updated_seq FROM relations WHERE source_id = ?`
	args := []any{sourceID}
	if relationKind != "" {
		q += ` AND relation_kind = ?`
		args = append(args, relationKind)
	}
	q += ` ORDER BY relation_kind ASC, target_id ASC LIMIT ?`
	args = append(args, int64(limit))
	return queryRelations(r.conn, q, args)
}

func (r *ReadTx) ListIncomingRelations(targetID, relationKind string, limit int) ([]Relation, error) {
	if limit <= 0 {
		limit = 64
	}
	q := `SELECT relation_kind, source_id, target_id, updated_seq FROM relations WHERE target_id = ?`
	args := []any{targetID}
	if relationKind != "" {
		q += ` AND relation_kind = ?`
		args = append(args, relationKind)
	}
	q += ` ORDER BY relation_kind ASC, source_id ASC LIMIT ?`
	args = append(args, int64(limit))
	return queryRelations(r.conn, q, args)
}

func queryRelations(conn *sqlite3.Conn, q string, args []any) ([]Relation, error) {
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, args); err != nil {
		return nil, err
	}
	out := make([]Relation, 0)
	for stmt.Step() {
		out = append(out, Relation{
			RelationKind: stmt.ColumnText(0),
			SourceID:     stmt.ColumnText(1),
			TargetID:     stmt.ColumnText(2),
			UpdatedSeq:   stmt.ColumnInt64(3),
		})
	}
	return out, stmt.Err()
}

// ============================================================================
// Paginated Queries #2, #3, #4, #5, #6, #7
// ============================================================================

type InboxItem struct {
	RowID        string
	ItemKind     string // proposal | procedure_negative | worktree_transition | work_episode | work_attempt | support_contract | capture_lane
	ObjectID     string
	ScopeKind    string // global | repository | worktree | task | unassigned
	RepositoryID *string
	WorktreeID   *string
	TaskID       *string
	UpdatedSeq   int64
	OccurredAtUS int64
	IngestedAtUS int64
	PayloadJSON  string
}

// repoReadableCond excludes rows belonging to purged, user_disabled, or trust_revoked repositories.
func repoReadableCond(col string) string {
	return `(` + col + ` IS NULL OR (` +
		`NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = ` + col + `)` +
		` AND NOT EXISTS (` +
		`SELECT 1 FROM repositories r WHERE r.repository_id = ` + col +
		` AND (r.user_disabled = 1 OR r.trust_revoked = 1))` +
		`))`
}

// worktreeReadableCond excludes rows whose worktree belongs to a purged, user_disabled, or trust_revoked repository.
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

// repoBlockedCond matches non-NULL repository IDs that are scope-purged, user_disabled, or trust_revoked.
func repoBlockedCond(col string) string {
	return `(` + col + ` IS NOT NULL AND (` +
		`EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = ` + col + `)` +
		` OR EXISTS (SELECT 1 FROM repositories r WHERE r.repository_id = ` + col +
		` AND (r.user_disabled = 1 OR r.trust_revoked = 1))` +
		`))`
}

// worktreeBlockedCond matches non-NULL worktree IDs whose current repository is purged, disabled, or revoked.
func worktreeBlockedCond(col string) string {
	return `(` + col + ` IS NOT NULL AND (` +
		`EXISTS (SELECT 1 FROM worktrees w JOIN scope_purges sp ON sp.repository_id = w.repository_id` +
		` WHERE w.worktree_id = ` + col + ` AND w.is_current = 1)` +
		` OR EXISTS (SELECT 1 FROM worktrees w JOIN repositories r ON r.repository_id = w.repository_id` +
		` WHERE w.worktree_id = ` + col + ` AND w.is_current = 1` +
		` AND (r.user_disabled = 1 OR r.trust_revoked = 1))` +
		`))`
}

// sourceInstanceReadableCond excludes source instances tied to any purged, disabled, or revoked repository
// via either sessions or retained source_records.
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

// sessionReadableCond excludes sessions tied to any purged, disabled, or revoked repository.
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

// repoNotPurgedCond excludes rows belonging to scope-purged repositories while
// retaining user_disabled and trust_revoked repositories for the review inbox.
func repoNotPurgedCond(col string) string {
	return `(` + col + ` IS NULL OR NOT EXISTS (` +
		`SELECT 1 FROM scope_purges sp WHERE sp.repository_id = ` + col + `))`
}

// worktreeNotPurgedCond excludes rows whose worktree belongs to a purged repository.
func worktreeNotPurgedCond(col string) string {
	return `(` + col + ` IS NULL OR NOT EXISTS (` +
		`SELECT 1 FROM worktrees w JOIN scope_purges sp ON sp.repository_id = w.repository_id` +
		` WHERE w.worktree_id = ` + col + ` AND w.is_current = 1))`
}

type taskScopeMembershipPayload struct {
	ScopeMemberships []struct {
		RepositoryInstanceID *string  `json:"repository_instance_id"`
		RepositoryID         *string  `json:"repository_id"`
		WorktreeInstanceID   *string  `json:"worktree_instance_id"`
		WorktreeID           *string  `json:"worktree_id"`
		WorktreeInstanceIDs  []string `json:"worktree_instance_ids"`
		WorktreeIDs          []string `json:"worktree_ids"`
	} `json:"scope_memberships"`
}

// ResolveTaskScopeLinks resolves all controlling repository IDs and linked worktree
// IDs for taskID across all 6 closure sources: workstreams, work_episodes,
// work_attempts, work_bindings, tasks.payload_json.scope_memberships, and worktrees.
func (r *ReadTx) ResolveTaskScopeLinks(taskID string) (repos []string, worktrees []string, err error) {
	if r == nil || r.conn == nil || taskID == "" {
		return nil, nil, nil
	}
	repoSet := make(map[string]struct{})
	wtSet := make(map[string]struct{})
	addRepo := func(s string) {
		if s != "" {
			repoSet[s] = struct{}{}
		}
	}
	addWt := func(s string) {
		if s != "" {
			wtSet[s] = struct{}{}
		}
	}

	// Sources 1-4: workstreams, work_episodes, work_attempts, work_bindings.
	stmt, _, err := r.conn.Prepare(`
		SELECT repository_id, worktree_id FROM workstreams WHERE task_id = ?
		UNION
		SELECT repository_id, worktree_id FROM work_episodes WHERE task_id = ?
		UNION
		SELECT repository_id, worktree_id FROM work_attempts WHERE task_id = ?
		UNION
		SELECT repository_id, worktree_id FROM work_bindings WHERE primary_task_id = ?
	`)
	if err != nil {
		return nil, nil, err
	}
	for i := 1; i <= 4; i++ {
		stmt.BindText(i, taskID)
	}
	for stmt.Step() {
		if repo := scanNullText(stmt, 0); repo != nil {
			addRepo(*repo)
		}
		if wt := scanNullText(stmt, 1); wt != nil {
			addWt(*wt)
		}
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return nil, nil, stepErr
	}

	// Source 5: tasks.payload_json.scope_memberships.
	tStmt, _, err := r.conn.Prepare(`SELECT payload_json FROM tasks WHERE task_id = ?`)
	if err != nil {
		return nil, nil, err
	}
	tStmt.BindText(1, taskID)
	for tStmt.Step() {
		var tp taskScopeMembershipPayload
		if json.Unmarshal([]byte(tStmt.ColumnText(0)), &tp) == nil {
			for _, sm := range tp.ScopeMemberships {
				if sm.RepositoryInstanceID != nil {
					addRepo(*sm.RepositoryInstanceID)
				}
				if sm.RepositoryID != nil {
					addRepo(*sm.RepositoryID)
				}
				if sm.WorktreeInstanceID != nil {
					addWt(*sm.WorktreeInstanceID)
				}
				if sm.WorktreeID != nil {
					addWt(*sm.WorktreeID)
				}
				for _, w := range sm.WorktreeInstanceIDs {
					addWt(w)
				}
				for _, w := range sm.WorktreeIDs {
					addWt(w)
				}
			}
		}
	}
	tErr := tStmt.Err()
	tStmt.Close()
	if tErr != nil {
		return nil, nil, tErr
	}

	// Source 6: worktree_id -> worktrees.repository_id.
	if len(wtSet) > 0 {
		worktrees = make([]string, 0, len(wtSet))
		for wid := range wtSet {
			worktrees = append(worktrees, wid)
		}
		sort.Strings(worktrees)
		const batchSize = 64
		for start := 0; start < len(worktrees); start += batchSize {
			end := min(start+batchSize, len(worktrees))
			batch := worktrees[start:end]
			ph := strings.Repeat("?,", len(batch))
			ph = ph[:len(ph)-1]
			wStmt, _, err := r.conn.Prepare(
				`SELECT DISTINCT repository_id FROM worktrees WHERE worktree_id IN (` + ph + `)`,
			)
			if err != nil {
				return nil, nil, err
			}
			for i, wid := range batch {
				wStmt.BindText(i+1, wid)
			}
			for wStmt.Step() {
				if repo := scanNullText(wStmt, 0); repo != nil {
					addRepo(*repo)
				}
			}
			wErr := wStmt.Err()
			wStmt.Close()
			if wErr != nil {
				return nil, nil, wErr
			}
		}
	}

	if len(repoSet) > 0 {
		repos = make([]string, 0, len(repoSet))
		for rid := range repoSet {
			repos = append(repos, rid)
		}
		sort.Strings(repos)
	}
	return repos, worktrees, nil
}

// ResolveTaskControllingRepos resolves all controlling repository IDs for taskID
// across all 6 closure sources: workstreams, work_episodes, work_attempts,
// work_bindings, tasks.payload_json.scope_memberships, and worktrees.
func (r *ReadTx) ResolveTaskControllingRepos(taskID string) ([]string, error) {
	repos, _, err := r.ResolveTaskScopeLinks(taskID)
	return repos, err
}

// ListWorktreeLinkedTaskIDs returns all distinct task IDs linked to worktreeID
// across workstreams, work_episodes, work_attempts, work_bindings, and
// tasks.payload_json.scope_memberships.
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
		var tp taskScopeMembershipPayload
		if json.Unmarshal([]byte(tStmt.ColumnText(1)), &tp) == nil {
			for _, sm := range tp.ScopeMemberships {
				matched := (sm.WorktreeInstanceID != nil && *sm.WorktreeInstanceID == worktreeID) ||
					(sm.WorktreeID != nil && *sm.WorktreeID == worktreeID)
				if !matched {
					for _, w := range sm.WorktreeInstanceIDs {
						if w == worktreeID {
							matched = true
							break
						}
					}
				}
				if !matched {
					for _, w := range sm.WorktreeIDs {
						if w == worktreeID {
							matched = true
							break
						}
					}
				}
				if matched {
					addTask(tid)
					break
				}
			}
		}
	}
	tErr := tStmt.Err()
	tStmt.Close()
	if tErr != nil {
		return nil, tErr
	}

	if len(taskSet) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(taskSet))
	for tid := range taskSet {
		out = append(out, tid)
	}
	sort.Strings(out)
	return out, nil
}

// ResolveTaskControllingRepos resolves controlling repository IDs for taskID on any store.Reader.
func ResolveTaskControllingRepos(r Reader, taskID string) ([]string, error) {
	if r == nil {
		return nil, nil
	}
	return r.readTx().ResolveTaskControllingRepos(taskID)
}

func (r *ReadTx) isRepoBlocked(repoID string) (bool, error) {
	if r == nil || r.conn == nil || repoID == "" {
		return false, nil
	}
	n, err := querySingleInt64(r.conn, `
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

func (r *ReadTx) isWorktreeBlocked(wtID string) (bool, error) {
	if r == nil || r.conn == nil || wtID == "" {
		return false, nil
	}
	stmt, _, err := r.conn.Prepare(`SELECT DISTINCT repository_id FROM worktrees WHERE worktree_id = ?`)
	if err != nil {
		return false, err
	}
	stmt.BindText(1, wtID)
	var repos []string
	for stmt.Step() {
		if rid := scanNullText(stmt, 0); rid != nil && *rid != "" {
			repos = append(repos, *rid)
		}
	}
	stepErr := stmt.Err()
	stmt.Close()
	if stepErr != nil {
		return false, stepErr
	}
	for _, rid := range repos {
		blocked, err := r.isRepoBlocked(rid)
		if err != nil || blocked {
			return blocked, err
		}
	}
	return false, nil
}

// IsTaskReadable returns false if ANY controlling repository of taskID across the
// 6-table closure is user_disabled, trust_revoked, or present in scope_purges.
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

// IsTaskReadable checks task readability across the 6-table closure on any store.Reader.
func IsTaskReadable(r Reader, taskID string) (bool, error) {
	if r == nil {
		return true, nil
	}
	return r.readTx().IsTaskReadable(taskID)
}

// IsTaskPurged returns true if ANY controlling repository of taskID across the
// 6-table closure is present in scope_purges.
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

// ListInbox (Query #2): ordered by (updated_seq DESC, row_id DESC), excluding
// deleted targets, purged repos, non-actionable items, and superseded/resumed attempts.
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

	start := 0
	if afterRowID != "" {
		found := false
		for i, item := range all {
			if item.RowID == afterRowID {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return nil, false, fmt.Errorf("%w: inbox cursor %q not found", ErrInvalidInput, afterRowID)
		}
	}
	rem := all[start:]
	hasMore := len(rem) > limit
	if hasMore {
		rem = rem[:limit]
	}
	return rem, hasMore, nil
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
			// Keep store.ListInbox purge-only (#829/#861): exclude only purged task repos.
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
	CursorKey    string // "object:work:<kind>:<id>"
	KindTier     int    // 0=repository, 1=task, 2=worktree
	Kind         string // "repository" | "task" | "worktree"
	ID           string
	RepositoryID *string
	UpdatedSeq   int64
	HasChildren  bool
	PayloadJSON  string
}

// ListScopes (Query #3): ordered by (kind_tier ASC [0=repo, 1=task, 2=wt],
// updated_seq DESC, id DESC) with cursor `"object:work:<kind>:<id>"`, limit cap 64.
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

	start := 0
	if afterCursor != "" {
		found := false
		for i, item := range all {
			if item.CursorKey == afterCursor {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return nil, false, fmt.Errorf("%w: scope cursor %q not found", ErrInvalidInput, afterCursor)
		}
	}
	rem := all[start:]
	hasMore := len(rem) > limit
	if hasMore {
		rem = rem[:limit]
	}
	return rem, hasMore, nil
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
	MemoryFilterAll        MemoryBrowseFilter = "all" // atoms + procedures + core_memberships (EXCLUDES digests & proposals!)
	MemoryFilterAtoms      MemoryBrowseFilter = "atoms"
	MemoryFilterProcedures MemoryBrowseFilter = "procedures"
	MemoryFilterCore       MemoryBrowseFilter = "core"
	MemoryFilterSummaries  MemoryBrowseFilter = "summaries"  // semantic_digests
	MemoryFilterReferences MemoryBrowseFilter = "references" // proposals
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
	TimeBasis     string // "" | "event" | "recorded"
	FromTimeUS    *int64
	UntilTimeUS   *int64
	After         *MemoryBrowseCursor
	Limit         int
}

type MemoryBrowseItem struct {
	RowID        string
	Kind         string // atom | procedure | core_membership | semantic_digest | proposal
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

// ListMemories (Query #4): supports all 4 sort orders (recorded_newest/oldest,
// event_newest/oldest); Filter=="all" explicitly excludes semantic_digests and
// proposals (matching projections/memories.rs:897-904); enforces scope,
// IncludeGlobal, time bounds, purges, and strict cursor validation.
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

	start := 0
	if q.After != nil {
		found := false
		for i, item := range all {
			if item.RowID == q.After.RowID &&
				item.UpdatedSeq == q.After.SourceEventSeq &&
				((q.Order != MemoryOrderEventNewest && q.Order != MemoryOrderEventOldest) || item.OccurredAtUS == q.After.EventTimeUS) {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return nil, false, fmt.Errorf("%w: memory browse cursor not verified", ErrInvalidInput)
		}
	}
	rem := all[start:]
	hasMore := len(rem) > limit
	if hasMore {
		rem = rem[:limit]
	}
	return rem, hasMore, nil
}

type OverviewReviewQuery struct {
	SelectionKind string // "" | "all" | "global" | "unassigned" | "repository" | "worktree" | "task"
	RepositoryID  string
	WorktreeID    string
	TaskID        string
	IncludeGlobal bool
	UseEventTime  bool
	TimeBasis     string // "" | "event" | "recorded"
	FromTimeUS    *int64
	UntilTimeUS   *int64
	Limit         int
}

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

// ListOverviewReviewPage (Query #5a): scoped, time-filtered, and disabled-repo-filtered
// pending reviews ordered by event_clock DESC when UseEventTime is true, else
// updated_seq DESC, row_id ASC, returning both the page items and exact TotalCount.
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

// ListOverviewReview (Query #5a): event_clock DESC when UseEventTime is true,
// else updated_seq DESC, row_id ASC.
func (r *ReadTx) ListOverviewReview(q OverviewReviewQuery) ([]InboxItem, error) {
	res, err := r.ListOverviewReviewPage(q)
	if err != nil {
		return nil, err
	}
	return res.Items, nil
}

type OverviewWorkQuery struct {
	SelectionKind string // "" | "all" | "global" | "unassigned" | "repository" | "worktree" | "task"
	RepositoryID  string
	WorktreeID    string
	TaskID        string
	IncludeGlobal bool
	UseEventTime  bool
	TimeBasis     string // "" | "event" | "recorded"
	FromTimeUS    *int64
	UntilTimeUS   *int64
	Limit         int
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

// ListOverviewWorkQuery (Query #5b): only current episodes with has_open_loops = 1
// matching scope, time_range, and readable repositories, ordered by event_clock DESC
// if UseEventTime else updated_seq DESC, revision_id ASC; attaches last_run max by
// (created_at_us DESC, derivation_run_id DESC).
func (r *ReadTx) ListOverviewWorkQuery(q OverviewWorkQuery) (*OverviewWorkResult, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = 32
	}
	selKind := resolveOverviewSelectionKind(q.SelectionKind, q.RepositoryID, q.WorktreeID, q.TaskID)
	if selKind == "global" {
		// Work episodes are never global scope.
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

// ListOverviewWork (Query #5b): only current episodes with has_open_loops = 1,
// ordered by event_clock DESC if UseEventTime else updated_seq DESC, revision_id ASC;
// attaches last_run max by (created_at_us DESC, derivation_run_id DESC).
func (r *ReadTx) ListOverviewWork(useEventTime bool, limit int) (*OverviewWorkResult, error) {
	return r.ListOverviewWorkQuery(OverviewWorkQuery{
		UseEventTime: useEventTime,
		Limit:        limit,
	})
}

func (r *ReadTx) getLatestDerivationRun(episodeID string) (*DerivationRun, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT derivation_run_id, episode_id, episode_revision_id, to_watermark, status,
		       fingerprint, created_at_us, updated_seq, usage_json, payload_json
		FROM derivation_runs
		WHERE episode_id = ?
		ORDER BY created_at_us DESC, derivation_run_id DESC
		LIMIT 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, episodeID)
	if !stmt.Step() {
		return nil, stmt.Err()
	}
	run := DerivationRun{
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
	}
	return &run, nil
}

type ReferenceItem struct {
	StableKey   string
	Kind        string // proposal | atom | procedure | core_membership | semantic_digest
	RevisionID  string
	UpdatedSeq  int64
	PayloadJSON string
}

// ListReferences (Query #6): ordered by (updated_seq DESC, stable_key DESC),
// validating `after: stable_key` and rejecting unseen cursors with ErrInvalidInput.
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
	stmt, _, err := r.conn.Prepare(q)
	if err != nil {
		return nil, false, err
	}
	defer stmt.Close()
	all := make([]ReferenceItem, 0)
	for stmt.Step() {
		all = append(all, ReferenceItem{
			StableKey:   stmt.ColumnText(0),
			Kind:        stmt.ColumnText(1),
			RevisionID:  stmt.ColumnText(2),
			UpdatedSeq:  stmt.ColumnInt64(3),
			PayloadJSON: stmt.ColumnText(4),
		})
	}
	if err := stmt.Err(); err != nil {
		return nil, false, err
	}

	start := 0
	if afterStableKey != "" {
		found := false
		for i, item := range all {
			if item.StableKey == afterStableKey {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return nil, false, fmt.Errorf("%w: reference cursor %q not found", ErrInvalidInput, afterStableKey)
		}
	}
	rem := all[start:]
	hasMore := len(rem) > limit
	if hasMore {
		rem = rem[:limit]
	}
	return rem, hasMore, nil
}

type RevisionCursor struct {
	UpdatedSeq int64
	RevisionID string
}

type RevisionItem struct {
	Kind        string // atom | proposal | procedure | core_membership | semantic_digest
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

// CountReadableRevisions returns the exact count of readable stored revisions for (kind, objectID),
// excluding scope-purged, user-disabled, and trust-revoked repositories (direct, via worktree,
// or via the 6-table task closure).
func (r *ReadTx) CountReadableRevisions(kind, objectID string) (int64, error) {
	all, err := r.collectReadableRevisions(kind, objectID)
	if err != nil {
		return 0, err
	}
	return int64(len(all)), nil
}

// ListRevisions (Query #7): ordered by (updated_seq DESC, revision_id ASC)
// across atom, proposal, procedure, core_membership, and semantic_digest lineages
// with strict found_after cursor validation and readable-repository/task filtering.
func (r *ReadTx) ListRevisions(kind, objectID string, after *RevisionCursor, limit int) ([]RevisionItem, bool, error) {
	if limit <= 0 {
		limit = 64
	}
	all, err := r.collectReadableRevisions(kind, objectID)
	if err != nil {
		return nil, false, err
	}

	start := 0
	if after != nil {
		found := false
		for i, item := range all {
			if item.UpdatedSeq == after.UpdatedSeq && item.RevisionID == after.RevisionID {
				start = i + 1
				found = true
				break
			}
		}
		if !found {
			return nil, false, fmt.Errorf("%w: revision cursor not found", ErrInvalidInput)
		}
	}
	rem := all[start:]
	hasMore := len(rem) > limit
	if hasMore {
		rem = rem[:limit]
	}
	return rem, hasMore, nil
}
