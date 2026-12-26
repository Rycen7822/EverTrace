package ingest

import (
	"encoding/json"
	"fmt"
	"slices"

	"evertrace/internal/model"
	"evertrace/internal/sqliteutil"
	"evertrace/internal/store"

	"github.com/ncruces/go-sqlite3"
)

const workBindingKindOperation = "operation"

type toolBindingPayload struct {
	Namespace      string   `json:"namespace"`
	ToolCallID     string   `json:"tool_call_id"`
	ToolName       string   `json:"tool_name,omitempty"`
	IntentObsIDs   []string `json:"intent_obs_ids"`
	ResultObsIDs   []string `json:"result_obs_ids"`
	ToolNameSet    []string `json:"tool_names,omitempty"`
	SourceSession  string   `json:"source_session_ref"`
	SourceInstance string   `json:"source_instance_id"`
}

// pairToolCallBinding creates or advances a `work_bindings` operation row
// linking Intent (tool call) and Result (tool output) observations sharing the
// same `(namespace, tool_call_id)` key.
//
// Resolution state rules (aligned with normalize.rs::source_local_pairs):
//   - 1 intent + 1 result with consistent tool name -> "paired"
//   - only intent(s) (1 intent, 0 results)         -> "provisional"
//   - only result(s) (0 intents, 1 result)         -> "unpaired"
//   - >1 intent, >1 result, or conflicting tool    -> "conflicted"
func pairToolCallBinding(
	tx *store.Tx,
	namespace string,
	toolCallID string,
	toolName string,
	role model.ObservationRole,
	obsID string,
	sessionRef string,
	sourceInstanceID string,
	repoID *string,
	wtID *string,
	taskID *string,
	episodeID *string,
	recordedAtUS int64,
) (bool, error) {
	if toolCallID == "" || (role != model.ObservationRoleIntent && role != model.ObservationRoleResult) {
		return false, nil
	}
	if namespace == "" {
		namespace = sessionRef
	}
	objectID := "toolcall:" + namespace + ":" + toolCallID

	prev, err := loadCurrentWorkBinding(tx.Conn(), workBindingKindOperation, objectID)
	if err != nil {
		return false, err
	}

	payload := toolBindingPayload{
		Namespace:      namespace,
		ToolCallID:     toolCallID,
		SourceSession:  sessionRef,
		SourceInstance: sourceInstanceID,
	}
	var (
		gen      int64 = 1
		predID   *string
		baseRepo = repoID
		baseWT   = wtID
		baseTask = taskID
		baseEp   = episodeID
	)
	if prev != nil {
		_ = json.Unmarshal([]byte(prev.PayloadJSON), &payload)
		// Idempotent skip if this observation was already paired on this binding.
		if slices.Contains(payload.IntentObsIDs, obsID) || slices.Contains(payload.ResultObsIDs, obsID) {
			return false, nil
		}
		gen = prev.Generation + 1
		pID := prev.RecordID
		predID = &pID
		if baseRepo == nil {
			baseRepo = prev.RepositoryID
		}
		if baseWT == nil {
			baseWT = prev.WorktreeID
		}
		if baseTask == nil {
			baseTask = prev.PrimaryTaskID
		}
		if baseEp == nil {
			baseEp = prev.EpisodeID
		}
	}

	switch role {
	case model.ObservationRoleIntent:
		payload.IntentObsIDs = appendUniqueSorted(payload.IntentObsIDs, obsID)
	case model.ObservationRoleResult:
		payload.ResultObsIDs = appendUniqueSorted(payload.ResultObsIDs, obsID)
	}
	if toolName != "" {
		payload.ToolNameSet = appendUniqueSorted(payload.ToolNameSet, toolName)
		if payload.ToolName == "" {
			payload.ToolName = toolName
		}
	}

	resState := computePairingResolutionState(payload)
	payloadBytes, err := json.Marshal(payload)
	if err != nil {
		return false, fmt.Errorf("ingest: marshal work_binding payload: %w", err)
	}

	opID := model.NewOperationID().String()
	revID := fmt.Sprintf("%s@%d", opID, gen)
	wb := store.WorkBinding{
		RecordID:            revID,
		RecordKind:          workBindingKindOperation,
		ObjectID:            objectID,
		RevisionID:          revID,
		Generation:          gen,
		PredecessorRecordID: predID,
		IsCurrent:           true,
		PrimaryTaskID:       baseTask,
		EpisodeID:           baseEp,
		RepositoryID:        baseRepo,
		WorktreeID:          baseWT,
		ResolutionState:     resState,
		RecordedAtUS:        recordedAtUS,
		UpdatedSeq:          tx.Seq(),
		PayloadJSON:         string(payloadBytes),
	}
	if err := tx.UpsertWorkBinding(wb); err != nil {
		return false, err
	}
	return true, nil
}

func computePairingResolutionState(p toolBindingPayload) string {
	nIntents := len(p.IntentObsIDs)
	nResults := len(p.ResultObsIDs)
	if len(p.ToolNameSet) > 1 {
		return "conflicted"
	}
	switch {
	case nIntents == 1 && nResults == 1:
		return "paired"
	case nIntents > 1 || nResults > 1:
		return "conflicted"
	case nIntents == 1 && nResults == 0:
		return "provisional"
	default:
		return "unpaired"
	}
}

func loadCurrentWorkBinding(conn *sqlite3.Conn, recordKind, objectID string) (*store.WorkBinding, error) {
	stmt, _, err := conn.Prepare(`
		SELECT record_id, record_kind, object_id, revision_id, generation, predecessor_record_id,
		       is_current, primary_task_id, primary_workstream_id, episode_id,
		       repository_id, worktree_id, resolution_state, recorded_at_us, updated_seq, payload_json
		FROM work_bindings
		WHERE record_kind = ? AND object_id = ? AND is_current = 1
		LIMIT 1
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	stmt.BindText(1, recordKind)
	stmt.BindText(2, objectID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, err
		}
		return nil, nil
	}
	wb := store.WorkBinding{
		RecordID:            stmt.ColumnText(0),
		RecordKind:          stmt.ColumnText(1),
		ObjectID:            stmt.ColumnText(2),
		RevisionID:          stmt.ColumnText(3),
		Generation:          stmt.ColumnInt64(4),
		PredecessorRecordID: sqliteutil.ScanNullText(stmt, 5),
		IsCurrent:           stmt.ColumnInt64(6) != 0,
		PrimaryTaskID:       sqliteutil.ScanNullText(stmt, 7),
		PrimaryWorkstreamID: sqliteutil.ScanNullText(stmt, 8),
		EpisodeID:           sqliteutil.ScanNullText(stmt, 9),
		RepositoryID:        sqliteutil.ScanNullText(stmt, 10),
		WorktreeID:          sqliteutil.ScanNullText(stmt, 11),
		ResolutionState:     stmt.ColumnText(12),
		RecordedAtUS:        stmt.ColumnInt64(13),
		UpdatedSeq:          stmt.ColumnInt64(14),
		PayloadJSON:         stmt.ColumnText(15),
	}
	return &wb, nil
}

func appendUniqueSorted(slice []string, item string) []string {
	if slices.Contains(slice, item) {
		return slice
	}
	slice = append(slice, item)
	slices.Sort(slice)
	return slice
}
