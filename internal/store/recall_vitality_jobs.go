package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/vector"
	"github.com/ncruces/go-sqlite3"
)

const (
	// MaxJobsReplyBytes is the 256 KiB reply byte cap enforced by ListJobs (Query #1).
	MaxJobsReplyBytes = 256 * 1024
	// MaxNegativePairs is the LRU capacity cap on deep_dream_negative_pairs.
	MaxNegativePairs = 4096
)

// ============================================================================
// recall_triggers, recall_needs, recall_ledger_events
// ============================================================================

func (tx *Tx) UpsertRecallTrigger(tr RecallTrigger) error {
	if tr.ContractID == "" || tr.SourceRevisionID == "" {
		return fmt.Errorf("%w: recall_trigger requires contract_id and source_revision_id", ErrInvalidInput)
	}
	return execSQL(tx.conn, `
		INSERT INTO recall_triggers (
			contract_id, source_revision_id, repository_id, worktree_id, task_id,
			support_state, source_watermark, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(contract_id) DO UPDATE SET
			source_revision_id = excluded.source_revision_id,
			repository_id      = excluded.repository_id,
			worktree_id        = excluded.worktree_id,
			task_id            = excluded.task_id,
			support_state      = excluded.support_state,
			source_watermark   = excluded.source_watermark,
			payload_json       = excluded.payload_json
	`, tr.ContractID, tr.SourceRevisionID, tr.RepositoryID, tr.WorktreeID, tr.TaskID,
		tr.SupportState, tr.SourceWatermark, tr.PayloadJSON)
}

func (tx *Tx) UpsertRecallNeed(n RecallNeed) error {
	if n.RecallNeedID == "" || n.RevisionID == "" {
		return fmt.Errorf("%w: recall_need requires recall_need_id and revision_id", ErrInvalidInput)
	}
	seq := n.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO recall_needs (
			recall_need_id, revision_id, session_id, execution_lane_id, task_id,
			workstream_id, episode_revision_id, repository_id, worktree_id,
			obligation_state, delivery_state, agent_response,
			active_presentation_attempt_id, active_retrieval_request_id,
			updated_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(recall_need_id) DO UPDATE SET
			revision_id                    = excluded.revision_id,
			obligation_state               = excluded.obligation_state,
			delivery_state                 = excluded.delivery_state,
			agent_response                 = excluded.agent_response,
			active_presentation_attempt_id = excluded.active_presentation_attempt_id,
			active_retrieval_request_id    = excluded.active_retrieval_request_id,
			updated_seq                    = excluded.updated_seq,
			payload_json                   = excluded.payload_json
	`, n.RecallNeedID, n.RevisionID, n.SessionID, n.ExecutionLaneID, n.TaskID,
		n.WorkstreamID, n.EpisodeRevisionID, n.RepositoryID, n.WorktreeID,
		n.ObligationState, n.DeliveryState, n.AgentResponse,
		n.ActivePresentationAttemptID, n.ActiveRetrievalRequestID,
		seq, n.PayloadJSON)
}

func (r *ReadTx) GetRecallNeed(recallNeedID string) (*RecallNeed, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT recall_need_id, revision_id, session_id, execution_lane_id, task_id,
		       workstream_id, episode_revision_id, repository_id, worktree_id,
		       obligation_state, delivery_state, agent_response,
		       active_presentation_attempt_id, active_retrieval_request_id,
		       updated_seq, payload_json
		FROM recall_needs WHERE recall_need_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, recallNeedID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	n := RecallNeed{
		RecallNeedID:                stmt.ColumnText(0),
		RevisionID:                  stmt.ColumnText(1),
		SessionID:                   stmt.ColumnText(2),
		ExecutionLaneID:             stmt.ColumnText(3),
		TaskID:                      stmt.ColumnText(4),
		WorkstreamID:                stmt.ColumnText(5),
		EpisodeRevisionID:           stmt.ColumnText(6),
		RepositoryID:                scanNullText(stmt, 7),
		WorktreeID:                  scanNullText(stmt, 8),
		ObligationState:             stmt.ColumnText(9),
		DeliveryState:               stmt.ColumnText(10),
		AgentResponse:               stmt.ColumnText(11),
		ActivePresentationAttemptID: scanNullText(stmt, 12),
		ActiveRetrievalRequestID:    scanNullText(stmt, 13),
		UpdatedSeq:                  stmt.ColumnInt64(14),
		PayloadJSON:                 stmt.ColumnText(15),
	}
	return &n, nil
}

func (tx *Tx) AppendRecallLedgerEvent(ev RecallLedgerEvent) (int64, error) {
	if ev.RecallNeedID == "" || ev.EventKind == "" {
		return 0, fmt.Errorf("%w: recall_ledger_event requires recall_need_id and event_kind", ErrInvalidInput)
	}
	srcSeq := ev.SourceSeq
	if srcSeq == 0 {
		srcSeq = tx.seq
	}
	stmt, _, err := tx.conn.Prepare(`
		INSERT INTO recall_ledger_events (
			recall_need_id, event_kind, retirement_reason, occurred_at_us, source_seq, payload_json
		) VALUES (?, ?, ?, ?, ?, ?)
		RETURNING event_seq
	`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, []any{
		ev.RecallNeedID, ev.EventKind, ev.RetirementReason, ev.OccurredAtUS, srcSeq, ev.PayloadJSON,
	}); err != nil {
		return 0, err
	}
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, err
		}
		return 0, ErrStoreCorrupt
	}
	return stmt.ColumnInt64(0), nil
}

// ============================================================================
// Unified Vitality: memory_vitality, proposal_audits, deep_dream_negative_pairs
// ============================================================================

func (tx *Tx) UpsertMemoryVitality(v MemoryVitality) error {
	if v.ObjectKind == "" || v.ObjectID == "" {
		return fmt.Errorf("%w: memory_vitality requires object_kind and object_id", ErrInvalidInput)
	}
	if v.State == "" {
		v.State = "active"
	}
	return execSQL(tx.conn, `
		INSERT INTO memory_vitality (
			object_kind, object_id, state, last_strong_use_at_us, strong_use_count,
			last_weak_hit_at_us, weak_streak, last_corroborated_at_us, manual_wake_at_us,
			dormant_at_us, dormant_reason, fade_multiplier_bps, updated_at_us
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(object_kind, object_id) DO UPDATE SET
			state                   = excluded.state,
			last_strong_use_at_us   = excluded.last_strong_use_at_us,
			strong_use_count        = excluded.strong_use_count,
			last_weak_hit_at_us     = excluded.last_weak_hit_at_us,
			weak_streak             = excluded.weak_streak,
			last_corroborated_at_us = excluded.last_corroborated_at_us,
			manual_wake_at_us       = excluded.manual_wake_at_us,
			dormant_at_us           = excluded.dormant_at_us,
			dormant_reason          = excluded.dormant_reason,
			fade_multiplier_bps     = excluded.fade_multiplier_bps,
			updated_at_us           = excluded.updated_at_us
	`, v.ObjectKind, v.ObjectID, v.State, v.LastStrongUseAtUS, v.StrongUseCount,
		v.LastWeakHitAtUS, v.WeakStreak, v.LastCorroboratedAtUS, v.ManualWakeAtUS,
		v.DormantAtUS, v.DormantReason, v.FadeMultiplierBPS, v.UpdatedAtUS)
}

func (r *ReadTx) GetMemoryVitality(objectKind, objectID string) (*MemoryVitality, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT object_kind, object_id, state, last_strong_use_at_us, strong_use_count,
		       last_weak_hit_at_us, weak_streak, last_corroborated_at_us, manual_wake_at_us,
		       dormant_at_us, dormant_reason, fade_multiplier_bps, updated_at_us
		FROM memory_vitality WHERE object_kind = ? AND object_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, objectKind)
	stmt.BindText(2, objectID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	v := ScanMemoryVitality(stmt)
	return &v, nil
}

// ScanMemoryVitality scans the 13 standard columns of a memory_vitality row.
func ScanMemoryVitality(stmt *sqlite3.Stmt) MemoryVitality {
	return MemoryVitality{
		ObjectKind:           stmt.ColumnText(0),
		ObjectID:             stmt.ColumnText(1),
		State:                stmt.ColumnText(2),
		LastStrongUseAtUS:    stmt.ColumnInt64(3),
		StrongUseCount:       stmt.ColumnInt64(4),
		LastWeakHitAtUS:      stmt.ColumnInt64(5),
		WeakStreak:           stmt.ColumnInt64(6),
		LastCorroboratedAtUS: stmt.ColumnInt64(7),
		ManualWakeAtUS:       stmt.ColumnInt64(8),
		DormantAtUS:          scanNullInt64(stmt, 9),
		DormantReason:        scanNullText(stmt, 10),
		FadeMultiplierBPS:    stmt.ColumnInt64(11),
		UpdatedAtUS:          stmt.ColumnInt64(12),
	}
}

// RecordWeakHit updates weak search hit tracking while enforcing:
//   - weak_streak is capped at maxStreak;
//   - weak hits NEVER wake a dormant memory!
func (tx *Tx) RecordWeakHit(objectKind, objectID string, nowUS, maxStreak int64) (*MemoryVitality, error) {
	if maxStreak <= 0 {
		maxStreak = 3
	}
	cur, err := tx.GetMemoryVitality(objectKind, objectID)
	if err != nil && err != ErrNotFound {
		return nil, err
	}
	if cur == nil {
		cur = &MemoryVitality{
			ObjectKind:        objectKind,
			ObjectID:          objectID,
			State:             "active",
			FadeMultiplierBPS: 10000,
		}
	}
	if cur.State == "dormant" {
		// Contract: weak search hits NEVER wake dormant memories or mutate dormant state.
		return cur, nil
	}
	cur.LastWeakHitAtUS = nowUS
	if cur.WeakStreak < maxStreak {
		cur.WeakStreak++
	}
	cur.UpdatedAtUS = nowUS
	if err := tx.UpsertMemoryVitality(*cur); err != nil {
		return nil, err
	}
	return cur, nil
}

// RecordStrongUse resets weak_streak=0, restores fade_multiplier_bps=10000,
// wakes dormant items to active, and increments strong_use_count when incrementCount=true.
func (tx *Tx) RecordStrongUse(objectKind, objectID string, nowUS int64, incrementCount, manualWake bool) (*MemoryVitality, error) {
	cur, err := tx.GetMemoryVitality(objectKind, objectID)
	if err != nil && err != ErrNotFound {
		return nil, err
	}
	if cur == nil {
		cur = &MemoryVitality{
			ObjectKind:        objectKind,
			ObjectID:          objectID,
			State:             "active",
			FadeMultiplierBPS: 10000,
		}
	}
	cur.State = "active"
	cur.WeakStreak = 0
	cur.FadeMultiplierBPS = 10000
	cur.DormantAtUS = nil
	cur.DormantReason = nil
	if incrementCount {
		cur.StrongUseCount++
	}
	if nowUS > cur.LastStrongUseAtUS {
		cur.LastStrongUseAtUS = nowUS
	}
	if manualWake {
		cur.ManualWakeAtUS = nowUS
	}
	cur.UpdatedAtUS = nowUS
	if err := tx.UpsertMemoryVitality(*cur); err != nil {
		return nil, err
	}
	return cur, nil
}

// UpsertProposalAudit updates proposal ignore/recurrence audit counters.
// Per vitality.rs:535-610: deep_dream_ignore_count resets to 0 on proposal_revision_id
// bump, while recurrence_count and last_recurred_at_us survive revision bumps.
func (tx *Tx) RecordProposalAudit(proposalID, proposalRevisionID string, deltaIgnore, deltaRecurrence int64, nowUS int64) (*ProposalAudit, error) {
	if proposalID == "" || proposalRevisionID == "" {
		return nil, fmt.Errorf("%w: proposal_audit requires proposal_id and proposal_revision_id", ErrInvalidInput)
	}
	cur, err := tx.GetProposalAudit(proposalID)
	if err != nil && err != ErrNotFound {
		return nil, err
	}
	if cur == nil {
		cur = &ProposalAudit{
			ProposalID:         proposalID,
			ProposalRevisionID: proposalRevisionID,
		}
	} else if cur.ProposalRevisionID != proposalRevisionID {
		// Revision bump resets deep_dream_ignore_count, preserves recurrence_count & last_recurred_at_us!
		cur.ProposalRevisionID = proposalRevisionID
		cur.DeepDreamIgnoreCount = 0
	}
	cur.DeepDreamIgnoreCount += deltaIgnore
	if cur.DeepDreamIgnoreCount < 0 {
		cur.DeepDreamIgnoreCount = 0
	}
	if deltaRecurrence > 0 {
		cur.RecurrenceCount += deltaRecurrence
		cur.LastRecurredAtUS = nowUS
	}
	cur.UpdatedAtUS = nowUS

	if err := execSQL(tx.conn, `
		INSERT INTO proposal_audits (
			proposal_id, proposal_revision_id, deep_dream_ignore_count,
			recurrence_count, last_recurred_at_us, updated_at_us
		) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(proposal_id) DO UPDATE SET
			proposal_revision_id    = excluded.proposal_revision_id,
			deep_dream_ignore_count = excluded.deep_dream_ignore_count,
			recurrence_count        = excluded.recurrence_count,
			last_recurred_at_us     = excluded.last_recurred_at_us,
			updated_at_us           = excluded.updated_at_us
	`, cur.ProposalID, cur.ProposalRevisionID, cur.DeepDreamIgnoreCount,
		cur.RecurrenceCount, cur.LastRecurredAtUS, cur.UpdatedAtUS); err != nil {
		return nil, err
	}
	return cur, nil
}

func (r *ReadTx) GetProposalAudit(proposalID string) (*ProposalAudit, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT proposal_id, proposal_revision_id, deep_dream_ignore_count,
		       recurrence_count, last_recurred_at_us, updated_at_us
		FROM proposal_audits WHERE proposal_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, proposalID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	pa := ScanProposalAudit(stmt)
	return &pa, nil
}

// ScanProposalAudit scans the 6 standard columns of a proposal_audits row.
func ScanProposalAudit(stmt *sqlite3.Stmt) ProposalAudit {
	return ProposalAudit{
		ProposalID:           stmt.ColumnText(0),
		ProposalRevisionID:   stmt.ColumnText(1),
		DeepDreamIgnoreCount: stmt.ColumnInt64(2),
		RecurrenceCount:      stmt.ColumnInt64(3),
		LastRecurredAtUS:     stmt.ColumnInt64(4),
		UpdatedAtUS:          stmt.ColumnInt64(5),
	}
}

// CanonicalNegativePairKey returns symmetric key `v1:<scope_kind>:<min(a,b)>:<max(a,b)>`.
func CanonicalNegativePairKey(scopeKind, idA, idB string) (key, leftID, rightID string, swapped bool) {
	if idA <= idB {
		return "v1:" + scopeKind + ":" + idA + ":" + idB, idA, idB, false
	}
	return "v1:" + scopeKind + ":" + idB + ":" + idA, idB, idA, true
}

// UpsertNegativePair stores a symmetric revision-scoped negative pair and
// enforces the LRU capacity cap of MaxNegativePairs (4096) by evicting oldest rows.
func (tx *Tx) UpsertNegativePair(scopeKind, idA, revA, idB, revB string, nowUS int64) error {
	if scopeKind == "" || idA == "" || idB == "" || revA == "" || revB == "" {
		return fmt.Errorf("%w: negative pair requires scope, ids, and revisions", ErrInvalidInput)
	}
	key, leftID, rightID, swapped := CanonicalNegativePairKey(scopeKind, idA, idB)
	leftRev, rightRev := revA, revB
	if swapped {
		leftRev, rightRev = revB, revA
	}
	if err := execSQL(tx.conn, `
		INSERT INTO deep_dream_negative_pairs (pair_key, left_id, left_rev, right_id, right_rev, updated_at_us)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(pair_key) DO UPDATE SET
			left_rev      = excluded.left_rev,
			right_rev     = excluded.right_rev,
			updated_at_us = excluded.updated_at_us
	`, key, leftID, leftRev, rightID, rightRev, nowUS); err != nil {
		return err
	}
	count, err := querySingleInt64(tx.conn, `SELECT COUNT(*) FROM deep_dream_negative_pairs`)
	if err != nil {
		return err
	}
	if count > MaxNegativePairs {
		excess := count - MaxNegativePairs
		if err := execSQL(tx.conn, `
			DELETE FROM deep_dream_negative_pairs
			WHERE pair_key IN (
				SELECT pair_key FROM deep_dream_negative_pairs
				ORDER BY updated_at_us ASC, pair_key ASC
				LIMIT ?
			)
		`, excess); err != nil {
			return err
		}
	}
	return nil
}

// HasMatchingNegativePair checks symmetrically whether (idA@revA, idB@revB) is
// currently recorded with matching revisions (automatically invalidating on rev bump).
func (r *ReadTx) HasMatchingNegativePair(scopeKind, idA, revA, idB, revB string) (bool, error) {
	key, _, _, swapped := CanonicalNegativePairKey(scopeKind, idA, idB)
	wantLeftRev, wantRightRev := revA, revB
	if swapped {
		wantLeftRev, wantRightRev = revB, revA
	}
	stmt, _, err := r.conn.Prepare(`SELECT left_rev, right_rev FROM deep_dream_negative_pairs WHERE pair_key = ?`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, key)
	if !stmt.Step() {
		return false, stmt.Err()
	}
	return stmt.ColumnText(0) == wantLeftRev && stmt.ColumnText(1) == wantRightRev, nil
}

// ============================================================================
// Durable Jobs Queue (5 active LLM lanes, priority ASC, non-unique idempotency_key)
// ============================================================================

func (tx *Tx) UpsertJob(j Job) error {
	if j.JobID == "" || j.IdempotencyKey == "" || j.Kind == "" {
		return fmt.Errorf("%w: job requires job_id, idempotency_key, kind", ErrInvalidInput)
	}
	if j.Attempt <= 0 {
		j.Attempt = 1
	}
	seq := j.UpdatedSeq
	if seq == 0 {
		seq = tx.seq
	}
	return execSQL(tx.conn, `
		INSERT INTO jobs (
			job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
			algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
			config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(job_id) DO UPDATE SET
			idempotency_key    = excluded.idempotency_key,
			target_revision    = excluded.target_revision,
			target_watermark   = excluded.target_watermark,
			target_generation  = excluded.target_generation,
			algorithm_revision = excluded.algorithm_revision,
			model_id           = excluded.model_id,
			priority           = excluded.priority,
			state              = excluded.state,
			attempt            = excluded.attempt,
			lease_until_us     = excluded.lease_until_us,
			backoff_until_us   = excluded.backoff_until_us,
			config_hash        = excluded.config_hash,
			budget_json        = excluded.budget_json,
			terminal_json      = excluded.terminal_json,
			occurred_at_us     = excluded.occurred_at_us,
			updated_seq        = excluded.updated_seq
	`, j.JobID, j.IdempotencyKey, j.Kind, j.TargetRevision, j.TargetWatermark, j.TargetGeneration,
		j.AlgorithmRevision, j.ModelID, j.Priority, j.State, j.Attempt, j.LeaseUntilUS, j.BackoffUntilUS,
		j.ConfigHash[:], j.BudgetJSON, j.TerminalJSON, j.OccurredAtUS, seq)
}

func (r *ReadTx) GetJob(jobID string) (*Job, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs WHERE job_id = ?
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, jobID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	j := scanJob(stmt)
	return &j, nil
}

// JobTerminalAudit is the canonical JSON payload stored in jobs.terminal_json.
type JobTerminalAudit struct {
	Outcome   string  `json:"outcome"`
	Reason    string  `json:"reason"`
	ResultRef *string `json:"result_ref,omitempty"`
}

// EncodeTerminalAudit canonically encodes a JobTerminalAudit JSON string.
func EncodeTerminalAudit(outcome, reason string, resultRef *string) string {
	audit := JobTerminalAudit{
		Outcome:   outcome,
		Reason:    reason,
		ResultRef: resultRef,
	}
	raw, err := codec.MarshalCanonical(audit)
	if err != nil {
		b, _ := json.Marshal(audit)
		return string(b)
	}
	return string(raw)
}

// DecodeTerminalAudit decodes jobs.terminal_json when non-empty and valid JSON.
func DecodeTerminalAudit(raw *string) (JobTerminalAudit, bool) {
	if raw == nil || *raw == "" {
		return JobTerminalAudit{}, false
	}
	var audit JobTerminalAudit
	if err := json.Unmarshal([]byte(*raw), &audit); err != nil {
		return JobTerminalAudit{}, false
	}
	return audit, true
}

// MakeTerminalJob returns a copy of job transitioned to a terminal state
// (clearing lease_until_us, resetting updated_seq=0, setting backoff_until_us,
// and canonically encoding terminal_json).
func MakeTerminalJob(
	job Job,
	state, outcome, reason string,
	resultRef *string,
	backoffUntilUS *int64,
) Job {
	out := job
	out.State = state
	out.LeaseUntilUS = nil
	out.BackoffUntilUS = backoffUntilUS
	out.UpdatedSeq = 0
	term := EncodeTerminalAudit(outcome, reason, resultRef)
	out.TerminalJSON = &term
	return out
}

// JobLeaseMatches verifies inside tx that job still holds its live lease in
// SQLite (state=="leased", matching attempt when job.Attempt>0, and matching
// lease_until_us when job.LeaseUntilUS!=nil). When the jobs row does not exist
// (ErrNotFound), it returns (allowMissing, nil): pipeline direct unit tests pass
// allowMissing=true while scheduler fencing passes allowMissing=false.
func (tx *Tx) JobLeaseMatches(job Job, allowMissing bool) (bool, error) {
	live, err := tx.GetJob(job.JobID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return allowMissing, nil
		}
		return false, err
	}
	if live.State != "leased" {
		return false, nil
	}
	if job.Attempt > 0 && live.Attempt != job.Attempt {
		return false, nil
	}
	if job.LeaseUntilUS != nil &&
		(live.LeaseUntilUS == nil || *live.LeaseUntilUS != *job.LeaseUntilUS) {
		return false, nil
	}
	return true, nil
}

// ListJobsByStates returns all jobs whose state is in states, ordered by
// (priority ASC, COALESCE(backoff_until_us, 0) ASC, updated_seq ASC, job_id ASC).
func (r *ReadTx) ListJobsByStates(states ...string) ([]Job, error) {
	unique := dedupSortedNonEmpty(states)
	if len(unique) == 0 {
		return []Job{}, nil
	}
	q := `
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE state IN (` + placeholders(len(unique)) + `)
		ORDER BY priority ASC, COALESCE(backoff_until_us, 0) ASC, updated_seq ASC, job_id ASC
	`
	return sqliteutil.QueryAll(r.conn, q, func(stmt *sqlite3.Stmt) (Job, error) {
		return ScanJob(stmt), nil
	}, stringsToAnyArgs(unique)...)
}

// ScanJob scans the 18 standard columns of a jobs row.
func ScanJob(stmt *sqlite3.Stmt) Job {
	var j Job
	j.JobID = stmt.ColumnText(0)
	j.IdempotencyKey = stmt.ColumnText(1)
	j.Kind = stmt.ColumnText(2)
	j.TargetRevision = stmt.ColumnText(3)
	j.TargetWatermark = stmt.ColumnInt64(4)
	j.TargetGeneration = stmt.ColumnInt64(5)
	j.AlgorithmRevision = stmt.ColumnText(6)
	j.ModelID = scanNullText(stmt, 7)
	j.Priority = stmt.ColumnInt64(8)
	j.State = stmt.ColumnText(9)
	j.Attempt = stmt.ColumnInt64(10)
	j.LeaseUntilUS = scanNullInt64(stmt, 11)
	j.BackoffUntilUS = scanNullInt64(stmt, 12)
	cfgBlob := stmt.ColumnRawBlob(13)
	if len(cfgBlob) == 32 {
		copy(j.ConfigHash[:], cfgBlob)
	}
	j.BudgetJSON = stmt.ColumnText(14)
	j.TerminalJSON = scanNullText(stmt, 15)
	j.OccurredAtUS = stmt.ColumnInt64(16)
	j.UpdatedSeq = stmt.ColumnInt64(17)
	return j
}

func scanJob(stmt *sqlite3.Stmt) Job { return ScanJob(stmt) }

// LatestJobByIdempotencyKey uses idx_jobs_idem_gen (kind, idempotency_key, target_generation DESC)
// because jobs.idempotency_key is intentionally non-unique across generations & replacements.
func (r *ReadTx) LatestJobByIdempotencyKey(kind, idempotencyKey string) (*Job, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE kind = ? AND idempotency_key = ?
		ORDER BY target_generation DESC, updated_seq DESC, job_id DESC
		LIMIT 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, kind)
	stmt.BindText(2, idempotencyKey)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	j := scanJob(stmt)
	return &j, nil
}

// LeaseNextJob atomically selects the highest-priority eligible queued job
// ordered by (priority ASC, COALESCE(backoff_until_us, 0) ASC, updated_seq ASC)
// — matching idx_jobs_sched where lower numeric priority = higher priority —
// and transitions it to 'leased' (preserving attempt).
// Queued rows superseded by any strictly newer target_generation row for the
// same (kind, idempotency_key) — regardless of the newer row's state — are
// excluded via idx_jobs_idem_gen so stale generations can never be leased.
func (tx *Tx) LeaseNextJob(nowUS, leaseUntilUS int64, kinds []string) (*Job, error) {
	conds := []string{
		`state = 'queued'`,
		`(backoff_until_us IS NULL OR backoff_until_us <= ?)`,
		`NOT EXISTS (` +
			`SELECT 1 FROM jobs j2 ` +
			`WHERE j2.kind = jobs.kind ` +
			`AND j2.idempotency_key = jobs.idempotency_key ` +
			`AND j2.target_generation > jobs.target_generation` +
			`)`,
	}
	args := []any{nowUS}
	if len(kinds) > 0 {
		conds = append(conds, `kind IN (`+placeholders(len(kinds))+`)`)
		for _, k := range kinds {
			args = append(args, k)
		}
	}
	stmt, _, err := tx.conn.Prepare(`
		SELECT job_id FROM jobs
		WHERE ` + strings.Join(conds, ` AND `) + `
		ORDER BY priority ASC, COALESCE(backoff_until_us, 0) ASC, updated_seq ASC, job_id ASC
		LIMIT 1
	`)
	if err != nil {
		return nil, err
	}
	if err := bindAnyArgs(stmt, args); err != nil {
		stmt.Close()
		return nil, err
	}
	if !stmt.Step() {
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return nil, stepErr
		}
		return nil, ErrNotFound
	}
	jobID := stmt.ColumnText(0)
	stmt.Close()

	if err := execSQL(tx.conn, `
		UPDATE jobs
		SET state = 'leased', lease_until_us = ?, updated_seq = ?
		WHERE job_id = ? AND state = 'queued'
	`, leaseUntilUS, tx.seq, jobID); err != nil {
		return nil, err
	}
	return tx.GetJob(jobID)
}

// FailIncompatibleQueuedJobs atomically marks queued jobs with mismatched
// config_hash as failed WITHOUT leasing them (preserving attempt unchanged).
func (tx *Tx) FailIncompatibleQueuedJobs(activeConfigHash [32]byte, terminalJSON string) (int, error) {
	if err := execSQL(tx.conn, `
		UPDATE jobs
		SET state = 'failed', terminal_json = ?, lease_until_us = NULL, updated_seq = ?
		WHERE state = 'queued' AND config_hash <> ?
	`, terminalJSON, tx.seq, activeConfigHash[:]); err != nil {
		return 0, err
	}
	return int(tx.conn.Changes()), nil
}

// ResetLeasedJobsToQueued moves all 'leased' jobs back to 'queued' while
// preserving `attempt` and `backoff_until_us`.
func (tx *Tx) ResetLeasedJobsToQueued() (int, error) {
	if err := execSQL(tx.conn, `
		UPDATE jobs
		SET state = 'queued', lease_until_us = NULL, updated_seq = ?
		WHERE state = 'leased'
	`, tx.seq); err != nil {
		return 0, err
	}
	return int(tx.conn.Changes()), nil
}

// ListJobs (Query #1): ordered by (updated_seq DESC, job_id DESC).
// Cursor `afterJobID` resolves to `(seq, job_id)` strict `<` bound, and enforces
// MaxJobsReplyBytes (256 KiB).
func (r *ReadTx) ListJobs(afterJobID string, limit int, maxBytes int) ([]Job, bool, error) {
	if limit <= 0 {
		limit = 64
	}
	if maxBytes <= 0 {
		maxBytes = MaxJobsReplyBytes
	}

	var conds []string
	var args []any
	if afterJobID != "" {
		cursorJob, err := r.GetJob(afterJobID)
		if err != nil {
			if err == ErrNotFound {
				return nil, false, fmt.Errorf("%w: jobs cursor %q not found", ErrInvalidInput, afterJobID)
			}
			return nil, false, err
		}
		conds = append(conds, `(updated_seq < ? OR (updated_seq = ? AND job_id < ?))`)
		args = append(args, cursorJob.UpdatedSeq, cursorJob.UpdatedSeq, cursorJob.JobID)
	}
	args = append(args, int64(limit+1))

	q := `
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
	`
	if len(conds) > 0 {
		q += ` WHERE ` + strings.Join(conds, ` AND `)
	}
	q += ` ORDER BY updated_seq DESC, job_id DESC LIMIT ?`

	stmt, _, err := r.conn.Prepare(q)
	if err != nil {
		return nil, false, err
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, args); err != nil {
		return nil, false, err
	}

	raw := make([]Job, 0)
	for stmt.Step() {
		raw = append(raw, scanJob(stmt))
	}
	if err := stmt.Err(); err != nil {
		return nil, false, err
	}

	hasMore := len(raw) > limit
	if hasMore {
		raw = raw[:limit]
	}

	out := make([]Job, 0, len(raw))
	usedBytes := 0
	for i, j := range raw {
		est := len(j.JobID) + len(j.IdempotencyKey) + len(j.BudgetJSON) + 256
		if j.TerminalJSON != nil {
			est += len(*j.TerminalJSON)
		}
		if i > 0 && usedBytes+est > maxBytes {
			hasMore = true
			break
		}
		usedBytes += est
		out = append(out, j)
	}
	return out, hasMore, nil
}

// ListDailyBudgetJobs queries the 5 active LLM job kinds since dayStartUS using
// idx_jobs_day_budget.
func (r *ReadTx) ListDailyBudgetJobs(dayStartUS int64) ([]Job, error) {
	stmt, _, err := r.conn.Prepare(`
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE kind IN (
			'semantic_synthesis_v1', 'session_episode_segmentation_v1',
			'asset_extraction_v1', 'procedure_distillation_v1', 'deep_dream_v1'
		)
		  AND occurred_at_us >= ?
		ORDER BY occurred_at_us DESC, job_id DESC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindInt64(1, dayStartUS)
	out := make([]Job, 0)
	for stmt.Step() {
		out = append(out, scanJob(stmt))
	}
	return out, stmt.Err()
}

// ============================================================================
// Vector Store Coordination (internal/vector SQ8Index)
// ============================================================================

// UpsertVectors persists quantized SQ8 vectors inside tx using the attached
// vector.SQ8Index (or an ephemeral index if none is attached).
func (tx *Tx) UpsertVectors(model string, dim uint32, entries []vector.UpsertEntry, nowUS int64) error {
	idx := tx.store.vectorIndex
	if idx == nil {
		idx = vector.NewIndex()
	}
	return idx.UpsertTx(tx.ctx, tx.conn, model, dim, entries, nowUS)
}

// DeleteVectors deletes vector rows inside tx using the attached vector.SQ8Index.
func (tx *Tx) DeleteVectors(docIDs []string) error {
	idx := tx.store.vectorIndex
	if idx == nil {
		idx = vector.NewIndex()
	}
	return idx.DeleteTx(tx.ctx, tx.conn, docIDs)
}

// ExistingVectorHashes returns existing content hashes for docIDs without
// loading the in-memory SQ8 slab.
func (r *ReadTx) ExistingVectorHashes(model string, dim uint32, docIDs []string) (map[string]string, error) {
	idx := r.store.vectorIndex
	if idx == nil {
		idx = vector.NewIndex()
	}
	return idx.ExistingHashes(r.ctx, r.conn, model, dim, docIDs)
}

// SearchVectors performs pre-filtered SQ8 cosine similarity search via the
// attached vector.SQ8Index (or returns empty if no index is attached).
func (r *ReadTx) SearchVectors(ctx context.Context, model string, query []float32, filter vector.ScopeFilter, topK int) ([]vector.Hit, error) {
	if ctx == nil {
		ctx = r.ctx
	}
	var idx *vector.SQ8Index
	if r.store != nil {
		idx = r.store.vectorIndex
	}
	if idx == nil {
		idx = vector.NewIndex()
	}
	return idx.Search(ctx, r.conn, model, query, filter, topK)
}
