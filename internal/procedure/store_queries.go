package procedure

import (
	"cmp"
	"encoding/json"
	"slices"

	"evertrace/internal/codec"
	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"
	"github.com/ncruces/go-sqlite3"
)

const procQueryBatchSize = 64

func scanProcRow(stmt *sqlite3.Stmt) store.Procedure {
	return store.Procedure{
		RevisionID:       stmt.ColumnText(0),
		ProcedureID:      stmt.ColumnText(1),
		IsCurrent:        stmt.ColumnInt64(2) != 0,
		ScopeKind:        stmt.ColumnText(3),
		RepositoryID:     sqliteutil.ScanNullText(stmt, 4),
		WorktreeID:       sqliteutil.ScanNullText(stmt, 5),
		PublicationState: stmt.ColumnText(6),
		SupportState:     sqliteutil.ScanNullText(stmt, 7),
		Title:            stmt.ColumnText(8),
		Summary:          stmt.ColumnText(9),
		CreatedAtUS:      stmt.ColumnInt64(10),
		OccurredAtUS:     stmt.ColumnInt64(11),
		IngestedAtUS:     stmt.ColumnInt64(12),
		UpdatedSeq:       stmt.ColumnInt64(13),
		PayloadJSON:      stmt.ColumnText(14),
	}
}

func loadCheckpointsForEpisodes(r *store.ReadTx, epRevs map[string]struct{}) ([]CheckpointWithSeq, error) {
	if len(epRevs) == 0 {
		return nil, nil
	}
	revIDs := make([]string, 0, len(epRevs))
	for id := range epRevs {
		if id != "" {
			revIDs = append(revIDs, id)
		}
	}
	if len(revIDs) == 0 {
		return nil, nil
	}
	slices.Sort(revIDs)

	type rawCP struct {
		cp  WorkCheckpointRecord
		seq uint64
		key string
	}
	var rows []rawCP
	for start := 0; start < len(revIDs); start += procQueryBatchSize {
		chunk := revIDs[start:min(start+procQueryBatchSize, len(revIDs))]
		q := `SELECT updated_seq, checkpoint_key, payload_json FROM work_checkpoints ` +
			`WHERE episode_revision_id IN (` + sqliteutil.Placeholders(len(chunk)) + `) ` +
			`ORDER BY updated_seq ASC, checkpoint_key ASC`
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		if err := sqliteutil.ForEach(r.Conn(), q, func(stmt *sqlite3.Stmt) error {
			seq := uint64(stmt.ColumnInt64(0))
			key := stmt.ColumnText(1)
			var cp WorkCheckpointRecord
			if err := json.Unmarshal([]byte(stmt.ColumnText(2)), &cp); err != nil {
				return ErrStoreCorrupt
			}
			rows = append(rows, rawCP{cp: cp, seq: seq, key: key})
			return nil
		}, args...); err != nil {
			return nil, err
		}
	}
	if len(revIDs) > procQueryBatchSize {
		slices.SortFunc(rows, func(a, b rawCP) int {
			if c := cmp.Compare(a.seq, b.seq); c != 0 {
				return c
			}
			return cmp.Compare(a.key, b.key)
		})
	}
	out := make([]CheckpointWithSeq, len(rows))
	for i, row := range rows {
		out[i] = CheckpointWithSeq{Checkpoint: row.cp, Seq: row.seq}
	}
	return out, nil
}

func loadActiveQuarantines(r *store.ReadTx) (map[model.RevisionID][]model.ProcedureLocalContext, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT procedure_revision_id, payload_json
		FROM procedure_negative_evidence
		WHERE level = 'suspected_harm' AND review_status IN ('pending', 'upheld')
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()

	out := make(map[model.RevisionID][]model.ProcedureLocalContext)
	for stmt.Step() {
		var neg model.ProcedureNegativeEvidence
		if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &neg); err != nil {
			return nil, ErrStoreCorrupt
		}
		if neg.LocalContext != nil {
			out[neg.ProcedureRevisionID] = append(out[neg.ProcedureRevisionID], *neg.LocalContext)
		}
	}
	return out, stmt.Err()
}

func hasActiveLocalQuarantine(r *store.ReadTx, procRevID string) (bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json
		FROM procedure_negative_evidence
		WHERE procedure_revision_id = ?
		  AND level = 'suspected_harm'
		  AND review_status IN ('pending', 'upheld')
	`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, procRevID)
	for stmt.Step() {
		var neg model.ProcedureNegativeEvidence
		if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &neg); err != nil {
			return false, ErrStoreCorrupt
		}
		if neg.LocalContext != nil {
			return true, nil
		}
	}
	return false, stmt.Err()
}

func hasActiveHarm(r *store.ReadTx, procRevID string) (bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT 1
		FROM procedure_negative_evidence
		WHERE procedure_revision_id = ?
		  AND level <> 'ineffective'
		  AND review_status IN ('pending', 'upheld')
		LIMIT 1
	`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, procRevID)
	if stmt.Step() {
		return true, nil
	}
	return false, stmt.Err()
}

func findUsageByRevTaskEpisode(r *store.ReadTx, procRevID, taskID, epRevID string) (*model.ProcedureUsageRevision, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json
		FROM procedure_usages
		WHERE procedure_revision_id = ? AND task_id = ? AND is_current = 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, procRevID)
	stmt.BindText(2, taskID)

	var found *model.ProcedureUsageRevision
	for stmt.Step() {
		var u model.ProcedureUsageRevision
		if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &u); err != nil {
			return nil, ErrStoreCorrupt
		}
		if u.ExposureEpisodeRevisionID.String() != epRevID {
			continue
		}
		if found != nil {
			return nil, ErrInvalidInput
		}
		cp := u
		found = &cp
	}
	return found, stmt.Err()
}

func loadRouteAudit(r *store.ReadTx, requestID string) (routeCommandAuditPayload, bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM governance_audit_events
		WHERE request_id = ? AND action = 'procedure_route'
	`)
	if err != nil {
		return routeCommandAuditPayload{}, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, requestID)
	if !stmt.Step() {
		return routeCommandAuditPayload{}, false, stmt.Err()
	}
	var out routeCommandAuditPayload
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &out); err != nil {
		return routeCommandAuditPayload{}, false, ErrStoreCorrupt
	}
	return out, true, nil
}

func loadCurrentProcedureUsage(r *store.ReadTx, usageID string) (*model.ProcedureUsageRevision, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM procedure_usages
		WHERE procedure_usage_id = ? AND is_current = 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, usageID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	var u model.ProcedureUsageRevision
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &u); err != nil {
		return nil, ErrStoreCorrupt
	}
	return &u, nil
}

func loadCurrentUsageByRevID(r *store.ReadTx, usageRevID string) (*model.ProcedureUsageRevision, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM procedure_usages
		WHERE usage_revision_id = ? AND is_current = 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, usageRevID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, ErrNotFound
	}
	var u model.ProcedureUsageRevision
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &u); err != nil {
		return nil, ErrStoreCorrupt
	}
	return &u, nil
}

func loadCurrentUsagesByProcRev(r *store.ReadTx, procRevID string) ([]model.ProcedureUsageRevision, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM procedure_usages
		WHERE procedure_revision_id = ? AND is_current = 1
		ORDER BY usage_revision_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, procRevID)
	var out []model.ProcedureUsageRevision
	for stmt.Step() {
		var u model.ProcedureUsageRevision
		if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &u); err != nil {
			return nil, ErrStoreCorrupt
		}
		out = append(out, u)
	}
	return out, stmt.Err()
}

// loadUsageReturnBoundary scans all revisions of usageID with stage >= Returned
// and returns the minimum source_watermark (exposure watermark) and minimum created_at_us
// (first returned time), matching usage.rs:1505-1518.
func loadUsageReturnBoundary(r *store.ReadTx, usageID string) (uint64, int64, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM procedure_usages
		WHERE procedure_usage_id = ?
	`)
	if err != nil {
		return 0, 0, err
	}
	defer stmt.Close()
	stmt.BindText(1, usageID)

	var minWM uint64
	var minTime int64
	found := false
	for stmt.Step() {
		var u model.ProcedureUsageRevision
		if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &u); err != nil {
			return 0, 0, ErrStoreCorrupt
		}
		if u.Stage.Rank() < model.UsageStageReturned.Rank() {
			continue
		}
		if !found {
			minWM = u.SourceWatermark
			minTime = u.CreatedAtUS
			found = true
		} else {
			if u.SourceWatermark < minWM {
				minWM = u.SourceWatermark
			}
			if u.CreatedAtUS < minTime {
				minTime = u.CreatedAtUS
			}
		}
	}
	if err := stmt.Err(); err != nil {
		return 0, 0, err
	}
	return minWM, minTime, nil
}

func loadCurrentTasks(r *store.ReadTx) (map[model.TaskID]TaskRecord, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT task_id, revision_id, lifecycle, payload_json FROM tasks WHERE is_current = 1`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make(map[model.TaskID]TaskRecord)
	for stmt.Step() {
		taskID := model.TaskID(stmt.ColumnText(0))
		revID := model.RevisionID(stmt.ColumnText(1))
		lc := TaskLifecycle(stmt.ColumnText(2))
		raw := stmt.ColumnText(3)
		var rec TaskRecord
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &rec); err != nil {
				return nil, ErrStoreCorrupt
			}
		}
		if rec.TaskID == "" {
			rec.TaskID = taskID
		}
		if rec.RevisionID == "" {
			rec.RevisionID = revID
		}
		if rec.Lifecycle == "" {
			rec.Lifecycle = lc
		}
		out[rec.TaskID] = rec
	}
	return out, stmt.Err()
}

func loadCurrentOutcomeSupportedUsages(r *store.ReadTx, target *model.RevisionID, limit int) ([]model.ProcedureUsageRevision, error) {
	q := `
		SELECT payload_json FROM procedure_usages
		WHERE is_current = 1 AND outcome_supported = 'true'
	`
	if target != nil {
		q += ` AND procedure_revision_id = ?`
	}
	q += ` ORDER BY usage_revision_id ASC LIMIT ?`

	stmt, _, err := r.Conn().Prepare(q)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	argIdx := 1
	if target != nil {
		stmt.BindText(argIdx, target.String())
		argIdx++
	}
	stmt.BindInt64(argIdx, int64(limit))

	var out []model.ProcedureUsageRevision
	for stmt.Step() {
		var u model.ProcedureUsageRevision
		if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &u); err != nil {
			return nil, ErrStoreCorrupt
		}
		if u.Stage == model.UsageStageOutcome && u.OutcomeSupported == model.ProcTruthTrue {
			out = append(out, u)
		}
	}
	return out, stmt.Err()
}

func loadCurrentProcedureStateEvent(r *store.ReadTx, procRevID string) (model.ProcedureStateEvent, bool, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM procedure_state_events
		WHERE procedure_revision_id = ? AND is_current = 1
		ORDER BY updated_seq DESC LIMIT 1
	`)
	if err != nil {
		return model.ProcedureStateEvent{}, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, procRevID)
	if !stmt.Step() {
		return model.ProcedureStateEvent{}, false, stmt.Err()
	}
	var ev model.ProcedureStateEvent
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &ev); err != nil {
		return model.ProcedureStateEvent{}, false, ErrStoreCorrupt
	}
	return ev, true, nil
}

func loadNegativesByProcRev(r *store.ReadTx, procRevID string) ([]store.ProcedureNegativeEvidence, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT negative_evidence_id, procedure_revision_id, task_id, repository_id, worktree_id,
		       level, review_status, latest_review_id, updated_seq, payload_json, latest_review_json
		FROM procedure_negative_evidence
		WHERE procedure_revision_id = ?
		ORDER BY updated_seq ASC, negative_evidence_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, procRevID)
	var out []store.ProcedureNegativeEvidence
	for stmt.Step() {
		out = append(out, scanNegativeRow(stmt))
	}
	return out, stmt.Err()
}

func loadNegativeRow(r *store.ReadTx, negID string) (store.ProcedureNegativeEvidence, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT negative_evidence_id, procedure_revision_id, task_id, repository_id, worktree_id,
		       level, review_status, latest_review_id, updated_seq, payload_json, latest_review_json
		FROM procedure_negative_evidence
		WHERE negative_evidence_id = ?
	`)
	if err != nil {
		return store.ProcedureNegativeEvidence{}, err
	}
	defer stmt.Close()
	stmt.BindText(1, negID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return store.ProcedureNegativeEvidence{}, err
		}
		return store.ProcedureNegativeEvidence{}, ErrNotFound
	}
	return scanNegativeRow(stmt), nil
}

// decodeNegativeReviewEvent decodes procedure_negative_evidence.latest_review_json
// accepting both canonical ProcedureNegativeReviewEvent JSON and pre-unification
// legacy Go v2 keys (decision, review_status, reviewed_at_us).
func decodeNegativeReviewEvent(row store.ProcedureNegativeEvidence) (ProcedureNegativeReviewEvent, bool, error) {
	if row.LatestReviewJSON == nil || *row.LatestReviewJSON == "" {
		return ProcedureNegativeReviewEvent{}, false, nil
	}
	var wire struct {
		ReviewEventID            model.RevisionID                    `json:"review_event_id"`
		NegativeEvidenceID       model.ProcedureNegativeEvidenceID   `json:"negative_evidence_id"`
		PredecessorReviewEventID *model.RevisionID                   `json:"predecessor_review_event_id,omitempty"`
		ReviewGeneration         uint32                              `json:"review_generation"`
		Status                   model.ProcedureNegativeReviewStatus `json:"status"`
		SuccessorUsageRevisionID *model.RevisionID                   `json:"successor_usage_revision_id,omitempty"`
		Reason                   string                              `json:"reason"`
		EvidenceRefs             codec.NonNilSlice[string]           `json:"evidence_refs"`
		CreatedAtUS              int64                               `json:"created_at_us"`
		// Legacy pre-unification keys written by older governance/review.go:
		Decision     string `json:"decision,omitempty"`
		ReviewStatus string `json:"review_status,omitempty"`
		ReviewedAtUS *int64 `json:"reviewed_at_us,omitempty"`
	}
	if err := json.Unmarshal([]byte(*row.LatestReviewJSON), &wire); err != nil {
		return ProcedureNegativeReviewEvent{}, false, ErrStoreCorrupt
	}
	rev := ProcedureNegativeReviewEvent{
		ReviewEventID:            wire.ReviewEventID,
		NegativeEvidenceID:       wire.NegativeEvidenceID,
		PredecessorReviewEventID: wire.PredecessorReviewEventID,
		ReviewGeneration:         wire.ReviewGeneration,
		Status:                   wire.Status,
		SuccessorUsageRevisionID: wire.SuccessorUsageRevisionID,
		Reason:                   wire.Reason,
		EvidenceRefs:             wire.EvidenceRefs,
		CreatedAtUS:              wire.CreatedAtUS,
	}
	if rev.NegativeEvidenceID == "" {
		rev.NegativeEvidenceID = model.ProcedureNegativeEvidenceID(row.NegativeEvidenceID)
	}
	if rev.ReviewEventID == "" && row.LatestReviewID != nil {
		rev.ReviewEventID = model.RevisionID(*row.LatestReviewID)
	}
	if rev.Status == "" {
		if wire.ReviewStatus != "" {
			rev.Status = model.ProcedureNegativeReviewStatus(wire.ReviewStatus)
		} else if row.ReviewStatus != "" {
			rev.Status = model.ProcedureNegativeReviewStatus(row.ReviewStatus)
		}
	}
	if rev.Reason == "" && wire.Decision != "" {
		rev.Reason = wire.Decision
	}
	if rev.CreatedAtUS == 0 && wire.ReviewedAtUS != nil {
		rev.CreatedAtUS = *wire.ReviewedAtUS
	}
	if rev.ReviewGeneration == 0 {
		if rev.Status == model.ProcNegReviewPending {
			rev.ReviewGeneration = 1
		} else {
			rev.ReviewGeneration = 2
		}
	}
	if rev.EvidenceRefs == nil {
		rev.EvidenceRefs = codec.NonNilSlice[string]{}
	}
	return rev, true, nil
}

func loadNegativeWithReview(
	r *store.ReadTx,
	negID string,
) (store.ProcedureNegativeEvidence, model.ProcedureNegativeEvidence, ProcedureNegativeReviewEvent, error) {
	row, err := loadNegativeRow(r, negID)
	if err != nil {
		return store.ProcedureNegativeEvidence{}, model.ProcedureNegativeEvidence{}, ProcedureNegativeReviewEvent{}, err
	}
	var neg model.ProcedureNegativeEvidence
	if err := json.Unmarshal([]byte(row.PayloadJSON), &neg); err != nil {
		return store.ProcedureNegativeEvidence{}, model.ProcedureNegativeEvidence{}, ProcedureNegativeReviewEvent{}, ErrStoreCorrupt
	}
	rev, ok, err := decodeNegativeReviewEvent(row)
	if err != nil {
		return store.ProcedureNegativeEvidence{}, model.ProcedureNegativeEvidence{}, ProcedureNegativeReviewEvent{}, err
	}
	if !ok {
		return store.ProcedureNegativeEvidence{}, model.ProcedureNegativeEvidence{}, ProcedureNegativeReviewEvent{}, ErrInvalidInput
	}
	return row, neg, rev, nil
}

func scanNegativeRow(stmt *sqlite3.Stmt) store.ProcedureNegativeEvidence {
	return store.ProcedureNegativeEvidence{
		NegativeEvidenceID:  stmt.ColumnText(0),
		ProcedureRevisionID: stmt.ColumnText(1),
		TaskID:              stmt.ColumnText(2),
		RepositoryID:        sqliteutil.ScanNullText(stmt, 3),
		WorktreeID:          sqliteutil.ScanNullText(stmt, 4),
		Level:               stmt.ColumnText(5),
		ReviewStatus:        stmt.ColumnText(6),
		LatestReviewID:      sqliteutil.ScanNullText(stmt, 7),
		UpdatedSeq:          stmt.ColumnInt64(8),
		PayloadJSON:         stmt.ColumnText(9),
		LatestReviewJSON:    sqliteutil.ScanNullText(stmt, 10),
	}
}

func loadResultByRevision(r *store.ReadTx, revID string) (ResultEvidenceRecord, uint64, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT updated_seq, payload_json FROM result_evidence
		WHERE revision_id = ?
	`)
	if err != nil {
		return ResultEvidenceRecord{}, 0, err
	}
	defer stmt.Close()
	stmt.BindText(1, revID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return ResultEvidenceRecord{}, 0, err
		}
		return ResultEvidenceRecord{}, 0, ErrNotFound
	}
	seq := uint64(stmt.ColumnInt64(0))
	var res ResultEvidenceRecord
	if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &res); err != nil {
		return ResultEvidenceRecord{}, 0, ErrStoreCorrupt
	}
	return res, seq, nil
}

func loadCurrentResultsForAttemptsAfter(r *store.ReadTx, attemptIDs []model.AttemptID, afterSeq uint64, limit int) ([]ResultEvidenceRecord, error) {
	if len(attemptIDs) == 0 || limit <= 0 {
		return nil, nil
	}
	stmt, _, err := r.Conn().Prepare(`
		SELECT attempt_id, payload_json FROM result_evidence
		WHERE is_current = 1 AND updated_seq > ?
		ORDER BY updated_seq ASC, revision_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindInt64(1, int64(afterSeq))

	var out []ResultEvidenceRecord
	for stmt.Step() {
		attID := model.AttemptID(stmt.ColumnText(0))
		if !slices.Contains(attemptIDs, attID) {
			continue
		}
		var res ResultEvidenceRecord
		if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &res); err != nil {
			return nil, ErrStoreCorrupt
		}
		out = append(out, res)
		if len(out) >= limit {
			break
		}
	}
	return out, stmt.Err()
}

func loadCurrentAttempt(r *store.ReadTx, attemptID string) (AttemptRecord, error) {
	stmt, _, err := r.Conn().Prepare(`
		SELECT payload_json FROM work_attempts
		WHERE attempt_id = ? AND is_current = 1
	`)
	if err != nil {
		return AttemptRecord{}, err
	}
	defer stmt.Close()
	stmt.BindText(1, attemptID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return AttemptRecord{}, err
		}
		return AttemptRecord{}, ErrNotFound
	}
	var att AttemptRecord
	if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &att); err != nil {
		return AttemptRecord{}, ErrStoreCorrupt
	}
	return att, nil
}

func loadWorkstreamStatus(r *store.ReadTx, wsID string) (string, bool, error) {
	stmt, _, err := r.Conn().Prepare(`SELECT status FROM workstreams WHERE workstream_id = ? AND is_current = 1`)
	if err != nil {
		return "", false, err
	}
	defer stmt.Close()
	stmt.BindText(1, wsID)
	if !stmt.Step() {
		return "", false, stmt.Err()
	}
	return stmt.ColumnText(0), true, nil
}

func hasBindingField(state model.ConstraintState, field model.ConstraintField) bool {
	for _, b := range state.Bindings {
		if b.Field == field {
			return true
		}
	}
	return false
}

func equalPtr[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
