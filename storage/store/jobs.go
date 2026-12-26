package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"evertrace/core/codec"
	"evertrace/storage/sqlite"
	"evertrace/storage/vector"
	"github.com/ncruces/go-sqlite3"
)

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
	j, err := queryOne(r.conn, `
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs WHERE job_id = ?
	`, func(stmt *sqlite3.Stmt) (Job, error) { return ScanJob(stmt), nil }, jobID)
	if err != nil {
		return nil, err
	}
	return &j, nil
}

type JobTerminalAudit struct {
	Outcome   string  `json:"outcome"`
	Reason    string  `json:"reason"`
	ResultRef *string `json:"result_ref,omitempty"`
}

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

func (tx *Tx) JobLeaseMatches(job Job) (bool, error) {
	live, err := tx.GetJob(job.JobID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return false, nil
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
	return sqlite.QueryAll(r.conn, q, func(stmt *sqlite3.Stmt) (Job, error) {
		return ScanJob(stmt), nil
	}, stringsToAnyArgs(unique)...)
}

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

func (r *ReadTx) LatestJobByIdempotencyKey(kind, idempotencyKey string) (*Job, error) {
	j, err := queryOne(r.conn, `
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE kind = ? AND idempotency_key = ?
		ORDER BY target_generation DESC, updated_seq DESC, job_id DESC
		LIMIT 1
	`, func(stmt *sqlite3.Stmt) (Job, error) { return ScanJob(stmt), nil }, kind, idempotencyKey)
	if err != nil {
		return nil, err
	}
	return &j, nil
}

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

	raw, hasMore, err := queryPage(r.conn, q, limit, func(stmt *sqlite3.Stmt) (Job, error) {
		return ScanJob(stmt), nil
	}, args...)
	if err != nil {
		return nil, false, err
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

func (r *ReadTx) ListDailyBudgetJobs(dayStartUS int64) ([]Job, error) {
	return queryAll(r.conn, `
		SELECT job_id, idempotency_key, kind, target_revision, target_watermark, target_generation,
		       algorithm_revision, model_id, priority, state, attempt, lease_until_us, backoff_until_us,
		       config_hash, budget_json, terminal_json, occurred_at_us, updated_seq
		FROM jobs
		WHERE kind IN (`+llmBudgetJobKindsSQL+`)
		  AND occurred_at_us >= ?
		ORDER BY occurred_at_us DESC, job_id DESC
	`, func(stmt *sqlite3.Stmt) (Job, error) { return ScanJob(stmt), nil }, dayStartUS)
}

func (tx *Tx) UpsertVectors(model string, dim uint32, entries []vector.UpsertEntry, nowUS int64) error {
	idx := tx.store.vectorIndex
	if idx == nil {
		idx = vector.NewIndex()
	}
	return idx.UpsertTx(tx.ctx, tx.conn, model, dim, entries, nowUS)
}

func (tx *Tx) DeleteVectors(docIDs []string) error {
	idx := tx.store.vectorIndex
	if idx == nil {
		idx = vector.NewIndex()
	}
	return idx.DeleteTx(tx.ctx, tx.conn, docIDs)
}

func (r *ReadTx) ExistingVectorHashes(model string, dim uint32, docIDs []string) (map[string]string, error) {
	idx := r.store.vectorIndex
	if idx == nil {
		idx = vector.NewIndex()
	}
	return idx.ExistingHashes(r.ctx, r.conn, model, dim, docIDs)
}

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
