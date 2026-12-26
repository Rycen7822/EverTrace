package migrate

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

type seqTimestamp struct {
	OccurredAtUS int64
	IngestedAtUS int64
}

type legacyObjectRow struct {
	RowID            string
	ObjectKind       string
	ObjectID         string
	CurrentRevID     string
	Lifecycle        string
	Epistemic        string
	Authority        string
	PublicationState string
	SupportState     *string
	RepositoryID     *string
	WorktreeID       *string
	TaskID           *string
	WorkstreamID     *string
	SessionID        *string
	PayloadJSON      []byte
	Seq              int64
}

type journalScanData struct {
	seqTimes           map[int64]seqTimestamp
	recallLedgerEvents []store.RecallLedgerEvent
	historicalTasks    []legacyObjectRow
	historicalStreams  []legacyObjectRow
	historicalWTs      []legacyObjectRow
	historicalWTTrans  []legacyObjectRow
	fallbackRows       map[string]legacyObjectRow
	fallbackProcStates map[string]string
}

type supportValidationInfo struct {
	depGen int64
	state  string
}

func readLegacyStoreMeta(conn *sqlite3.Conn) (frontier int64, schemaVer int64, err error) {
	stmt, _, err := conn.Prepare(`SELECT frontier, schema_version FROM store_meta WHERE id = 1`)
	if err != nil {
		return 0, 0, fmt.Errorf("migrate: prepare legacy store_meta: %w", err)
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, 0, err
		}
		return 0, 0, fmt.Errorf("%w: legacy store_meta singleton row missing", ErrUnsupportedSchema)
	}
	f, err := DecodeSeqBlob(stmt.ColumnRawBlob(0))
	if err != nil {
		return 0, 0, fmt.Errorf("migrate: decode store_meta.frontier: %w", err)
	}
	return f, stmt.ColumnInt64(1), nil
}

func readLegacyJournalFrontier(conn *sqlite3.Conn) (int64, error) {
	stmt, _, err := conn.Prepare(`SELECT seq FROM journal_events ORDER BY seq DESC LIMIT 1`)
	if err != nil {
		return 0, fmt.Errorf("migrate: prepare journal tip: %w", err)
	}
	defer stmt.Close()
	if !stmt.Step() {
		return 0, stmt.Err()
	}
	return DecodeSeqBlob(stmt.ColumnRawBlob(0))
}

func scanLegacyJournal(
	ctx context.Context,
	conn *sqlite3.Conn,
	dec *LegacyPayloadDecoder,
	useJournalFallback bool,
	overlayObjectRows bool,
	metaFrontier int64,
	report *MigrationReport,
) (*journalScanData, error) {
	data := &journalScanData{
		seqTimes: make(map[int64]seqTimestamp),
	}
	if useJournalFallback {
		data.fallbackRows = make(map[string]legacyObjectRow)
		data.fallbackProcStates = make(map[string]string)
	}

	lookupExisting := func(rowID string) (*legacyObjectRow, error) {
		if r, ok := data.fallbackRows[rowID]; ok {
			cp := r
			return &cp, nil
		}
		if !overlayObjectRows {
			return nil, nil
		}
		return loadLegacyObjectRowExact(conn, dec, rowID)
	}

	stmt, _, err := conn.Prepare(`
		SELECT seq, event_type, occurred_at_us, ingested_at_us,
		       repository_id, worktree_id, task_id, workstream_id, session_id,
		       typeof(payload_json), payload_json
		FROM journal_events
		ORDER BY seq ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("migrate: prepare journal_events scan: %w", err)
	}
	defer stmt.Close()

	for stmt.Step() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		seq, err := DecodeSeqBlob(stmt.ColumnRawBlob(0))
		if err != nil {
			return nil, fmt.Errorf("migrate: decode journal_events.seq: %w", err)
		}
		evType := stmt.ColumnText(1)
		occUS := stmt.ColumnInt64(2)
		ingUS := stmt.ColumnInt64(3)

		if isHotTimestampEvent(evType) {
			data.seqTimes[seq] = seqTimestamp{OccurredAtUS: occUS, IngestedAtUS: ingUS}
		}

		replayEvent := useJournalFallback && (!overlayObjectRows || seq > metaFrontier)
		needDecode := replayEvent ||
			evType == "recall_ledger_recorded_v1" ||
			evType == "task_recorded_v1" ||
			evType == "workstream_recorded_v1" ||
			evType == "worktree_instance_recorded_v1" ||
			evType == "worktree_transition_recorded_v1"

		if !needDecode {
			report.Counts.SkippedJournalEvents++
			continue
		}

		rawType := stmt.ColumnText(9)
		rawBytes := readPayloadColumnBytes(stmt, rawType, 10)
		decoded, err := dec.Decode(rawType, rawBytes)
		if err != nil {
			return nil, fmt.Errorf("migrate: decode journal_events seq=%d (%s): %w", seq, evType, err)
		}

		row := legacyObjectRow{
			RepositoryID: sqlite.ScanNullText(stmt, 4),
			WorktreeID:   sqlite.ScanNullText(stmt, 5),
			TaskID:       sqlite.ScanNullText(stmt, 6),
			WorkstreamID: sqlite.ScanNullText(stmt, 7),
			SessionID:    sqlite.ScanNullText(stmt, 8),
			PayloadJSON:  decoded,
			Seq:          seq,
		}

		switch evType {
		case "recall_ledger_recorded_v1":
			if ev, ok := parseRecallLedgerEvent(decoded, occUS, seq); ok {
				data.recallLedgerEvents = append(data.recallLedgerEvents, ev)
			}
		case "task_recorded_v1":
			row.ObjectKind = "task"
			data.historicalTasks = append(data.historicalTasks, row)
		case "workstream_recorded_v1":
			row.ObjectKind = "workstream"
			data.historicalStreams = append(data.historicalStreams, row)
		case "worktree_instance_recorded_v1":
			row.ObjectKind = "worktree"
			data.historicalWTs = append(data.historicalWTs, row)
		case "worktree_transition_recorded_v1":
			row.ObjectKind = "worktree_transition"
			data.historicalWTTrans = append(data.historicalWTTrans, row)
		}

		if replayEvent {
			if err := applyJournalEventToFallback(row, data, lookupExisting); err != nil {
				return nil, err
			}
		} else {
			report.Counts.SkippedJournalEvents++
		}
	}
	if err := stmt.Err(); err != nil {
		return nil, fmt.Errorf("migrate: step journal_events: %w", err)
	}
	return data, nil
}

func isHotTimestampEvent(evType string) bool {
	switch evType {
	case "atom_recorded_v1",
		"procedure_revision_recorded_v1",
		"revision_proposal_recorded_v1",
		"core_membership_recorded_v1",
		"semantic_digest_recorded_v1",
		"work_episode_recorded_v1",
		"task_recorded_v1",
		"job_state_v1",
		"recall_ledger_recorded_v1":
		return true
	default:
		return false
	}
}

type fallbackRowRule struct {
	keyField      string
	altKeyField   string
	rowPrefix     string
	objectKind    string
	objectIDField string
	setCurrentRev bool
}

var fallbackRowRules = map[string]fallbackRowRule{
	"repository_instance_recorded": {
		keyField: "repository_id", rowPrefix: "object:work:repository:",
		objectKind: "repository", objectIDField: "repository_id",
	},
	"worktree_instance_recorded": {
		keyField: "worktree_instance_id", rowPrefix: "object:work:worktree:",
		objectKind: "worktree", objectIDField: "worktree_instance_id",
	},
	"worktree_snapshot_recorded": {
		keyField: "worktree_snapshot_id", rowPrefix: "object:work:worktree_snapshot:",
		objectKind: "worktree_snapshot", objectIDField: "worktree_snapshot_id",
	},
	"worktree_transition_recorded": {
		keyField: "worktree_transition_id", rowPrefix: "object:work:worktree_transition:",
		objectKind: "worktree_transition", objectIDField: "worktree_transition_id",
	},
	"capability_inventory_recorded": {
		keyField: "job_id", rowPrefix: "object:evidence:capability_inventory:",
		objectKind: "capability_inventory", objectIDField: "job_id",
	},
	"task_recorded": {
		keyField: "task_id", rowPrefix: "object:work:task:",
		objectKind: "task", objectIDField: "task_id",
	},
	"workstream_recorded": {
		keyField: "workstream_id", rowPrefix: "object:work:workstream:",
		objectKind: "workstream", objectIDField: "workstream_id",
	},
	"execution_lane_recorded": {
		keyField: "execution_lane_id", rowPrefix: "object:work:execution_lane:",
		objectKind: "execution_lane", objectIDField: "execution_lane_id",
	},
	"capture_receipt_recorded": {
		keyField: "execution_lane_id", rowPrefix: "object:evidence:capture_receipt:",
		objectKind: "capture_receipt", objectIDField: "execution_lane_id",
	},
	"capture_gap_marker_recorded": {
		keyField: "marker_id", rowPrefix: "object:evidence:capture_gap_marker:",
		objectKind: "capture_gap_marker", objectIDField: "marker_id",
	},
	"attempt_recorded": {
		keyField: "revision_id", rowPrefix: "object:work:attempt:",
		objectKind: "attempt", objectIDField: "attempt_id", setCurrentRev: true,
	},
	"result_evidence_recorded": {
		keyField: "revision_id", rowPrefix: "object:work:result_evidence:",
		objectKind: "result_evidence", objectIDField: "result_evidence_id", setCurrentRev: true,
	},
	"work_episode_recorded": {
		keyField: "revision_id", rowPrefix: "object:work:work_episode:",
		objectKind: "work_episode", objectIDField: "episode_id",
	},
	"work_checkpoint_recorded": {
		keyField: "episode_revision_id", rowPrefix: "object:work:work_checkpoint:",
		objectKind: "work_checkpoint",
	},
	"scenario_recorded": {
		keyField: "revision_id", altKeyField: "scenario_id",
		rowPrefix: "object:work:scenario:", objectKind: "scenario",
	},
	"atom_recorded": {
		keyField: "revision_id", rowPrefix: "object:atom:atom_revision:",
		objectKind: "atom_revision", objectIDField: "atom_id",
	},
	"procedure_usage_recorded": {
		keyField: "usage_revision_id", rowPrefix: "object:procedure_usage:",
		objectKind: "procedure_usage_revision",
	},
	"procedure_negative_evidence_recorded": {
		keyField: "negative_evidence_id", rowPrefix: "object:procedure_negative:",
		objectKind: "procedure_negative_evidence",
	},
	"procedure_negative_review_recorded": {
		keyField: "review_event_id", altKeyField: "review_id",
		rowPrefix: "object:procedure_negative_review:", objectKind: "procedure_negative_review",
	},
	"revision_proposal_recorded": {
		keyField: "proposal_revision_id", rowPrefix: "object:revision_proposal:revision_proposal_revision:",
		objectKind: "revision_proposal_revision", objectIDField: "proposal_id",
	},
	"core_membership_recorded": {
		keyField: "membership_revision_id", rowPrefix: "object:atom:core_membership:",
		objectKind: "core_membership", objectIDField: "core_membership_id",
	},
	"global_support_contract_recorded": {
		keyField: "support_contract_revision_id", rowPrefix: "object:atom:global_support_contract:",
		objectKind: "global_support_contract",
	},
	"global_support_validation_recorded": {
		keyField: "validation_revision_id", rowPrefix: "object:atom:global_support_validation:",
		objectKind: "global_support_validation",
	},
	"semantic_digest_recorded": {
		keyField: "semantic_digest_id", rowPrefix: "object:work:semantic_digest:",
		objectKind: "semantic_digest",
	},
	"semantic_derivation_run_recorded": {
		keyField: "derivation_run_id", rowPrefix: "object:work:semantic_derivation_run:",
		objectKind: "semantic_derivation_run",
	},
	"source_receipt_recorded": {
		keyField: "source_receipt_id", rowPrefix: "object:evidence:source_receipt:",
		objectKind: "source_receipt",
	},
	"source_observation_recorded": {
		keyField: "source_observation_id", rowPrefix: "object:evidence:source_observation:",
		objectKind: "source_observation",
	},
	"evidence_surface_recorded": {
		keyField: "source_observation_revision_ref", rowPrefix: "projection:evidence_surface:",
		objectKind: "evidence_surface",
	},
	"job_state": {
		keyField: "job_id", rowPrefix: "runtime:job:",
	},
	"recall_need": {
		keyField: "recall_need_id", rowPrefix: "runtime:recall_need:",
		objectKind: "recall_need",
	},
}

func applyJournalEventToFallback(
	row legacyObjectRow,
	data *journalScanData,
	lookupExisting func(string) (*legacyObjectRow, error),
) error {
	kind, val, ok := unwrapJournalPayload(row.PayloadJSON)
	if !ok {
		return nil
	}
	var m map[string]any
	_ = json.Unmarshal(val, &m)
	str := func(k string) string {
		s, _ := m[k].(string)
		return s
	}
	if rule, ok := fallbackRowRules[kind]; ok {
		id := str(rule.keyField)
		if id == "" && rule.altKeyField != "" {
			id = str(rule.altKeyField)
		}
		if id != "" {
			row.RowID = rule.rowPrefix + id
			if rule.objectKind != "" {
				row.ObjectKind = rule.objectKind
			}
			if rule.objectIDField != "" {
				row.ObjectID = str(rule.objectIDField)
			}
			if rule.setCurrentRev {
				row.CurrentRevID = id
			}
			data.fallbackRows[row.RowID] = row
		}
		return nil
	}
	switch kind {
	case "object_deletion_ledger_recorded":
		if tgt, ok := m["target"].(map[string]any); ok {
			ref := deletionTargetRefFromMap(tgt)
			if ref != "" {
				row.RowID = "projection:object_deletion:" + ref
				row.ObjectKind = "object_deletion_ledger"
				data.fallbackRows[row.RowID] = row
			}
		}
	case "scope_purge_progress_recorded":
		if tgt, ok := m["target"].(map[string]any); ok {
			if rid, _ := tgt["repository_id"].(string); rid != "" {
				row.RowID = "projection:scope_purge:repository:" + rid
				row.ObjectKind = "scope_purge_progress"
				data.fallbackRows[row.RowID] = row
			}
		}
	case "work_artifact_recorded":
		applyWorkArtifactToFallback(m, row, data)
	case "work_binding_recorded":
		applyWorkBindingToFallback(m, row, data)
	case "procedure_revision_recorded":
		if pid, revID := str("procedure_id"), str("revision_id"); pid != "" && revID != "" {
			row.RowID = "object:procedure:" + pid + ":" + revID
			row.ObjectKind = "procedure_revision"
			row.ObjectID = pid
			data.fallbackRows[row.RowID] = row
		}
	case "procedure_state_recorded":
		if id := str("state_event_id"); id != "" {
			row.RowID = "object:procedure_state:" + id
			row.ObjectKind = "procedure_state_event"
			data.fallbackRows[row.RowID] = row
		}
		if procRev, toState := str("procedure_revision_id"), str("to_state"); procRev != "" && toState != "" {
			data.fallbackProcStates[procRev] = toState
		}
	case "source_ingest_watermark":
		if sid, srev := str("source_instance_id"), str("source_revision"); sid != "" && srev != "" {
			row.RowID = "runtime:watermark:source:" + sid + ":" + srev
			data.fallbackRows[row.RowID] = row
		}
	case "config_audit":
		applyConfigAuditToFallback(m, row, data)
	case "session_import_event_recorded":
		if err := applySessionImportEventToFallback(val, row, data, lookupExisting); err != nil {
			return err
		}
	case "session_import_current":
		sourceKey := str("source_instance_id")
		if sourceKey == "" {
			sourceKey = str("session_id")
		}
		if sourceKey != "" {
			row.RowID = "runtime:session_import:" + sourceKey
			row.ObjectKind = "session_import_current"
			row.PayloadJSON = cloneBytes(val)
			data.fallbackRows[row.RowID] = row
		}
	case "recall_ledger_recorded":
		if err := applyRecallLedgerEventToFallback(val, row, data, lookupExisting); err != nil {
			return err
		}
	case "recall_trigger", "recall_trigger_index":
		id := str("contract_id")
		if id == "" {
			var fcc struct {
				ID [32]byte `json:"future_cue_contract_id"`
			}
			if json.Unmarshal(val, &fcc) == nil && fcc.ID != ([32]byte{}) {
				id = hex.EncodeToString(fcc.ID[:])
			}
		}
		if id != "" {
			row.RowID = "projection:recall_trigger:" + id
			row.ObjectKind = "recall_trigger_index"
			data.fallbackRows[row.RowID] = row
		}
	}
	return nil
}

func applyWorkArtifactToFallback(m map[string]any, row legacyObjectRow, data *journalScanData) {
	revMap, ok := m["revision"].(map[string]any)
	if !ok {
		return
	}
	revID, _ := revMap["revision_id"].(string)
	if revID == "" {
		return
	}
	if scopeMap, ok := revMap["scope"].(map[string]any); ok {
		if row.RepositoryID == nil {
			if rid, _ := scopeMap["repository_instance_id"].(string); rid != "" {
				row.RepositoryID = strPtr(rid)
			} else if rid, _ := scopeMap["repository_id"].(string); rid != "" {
				row.RepositoryID = strPtr(rid)
			}
		}
		if row.WorktreeID == nil {
			if wid, _ := scopeMap["worktree_instance_id"].(string); wid != "" {
				row.WorktreeID = strPtr(wid)
			} else if wid, _ := scopeMap["worktree_id"].(string); wid != "" {
				row.WorktreeID = strPtr(wid)
			}
		}
		if row.TaskID == nil {
			if tid, _ := scopeMap["task_id"].(string); tid != "" {
				row.TaskID = strPtr(tid)
			}
		}
	}
	row.RowID = "object:work:work_artifact:" + revID
	row.ObjectKind = "work_artifact"
	if id, _ := m["work_artifact_id"].(string); id != "" {
		row.ObjectID = id
	}
	row.CurrentRevID = revID
	data.fallbackRows[row.RowID] = row
}

func applyWorkBindingToFallback(m map[string]any, row legacyObjectRow, data *journalScanData) {
	revID, _ := m["work_binding_revision_id"].(string)
	if revID == "" {
		return
	}
	if primary, ok := m["primary_binding"].(map[string]any); ok {
		if row.TaskID == nil {
			if tid, _ := primary["task_id"].(string); tid != "" {
				row.TaskID = strPtr(tid)
			}
		}
		if row.WorkstreamID == nil {
			if wsid, _ := primary["workstream_id"].(string); wsid != "" {
				row.WorkstreamID = strPtr(wsid)
			}
		}
	}
	objID, _ := m["work_binding_id"].(string)
	if objID == "" {
		objID = revID
	}
	row.RowID = "object:work:work_binding:" + revID
	row.ObjectKind = "work_binding"
	row.ObjectID = objID
	row.CurrentRevID = revID
	data.fallbackRows[row.RowID] = row
}

func applyConfigAuditToFallback(m map[string]any, row legacyObjectRow, data *journalScanData) {
	reload, hasReload := m["reload"].(map[string]any)
	isApplied := !hasReload
	if hasReload {
		outcome, _ := reload["outcome"].(string)
		isApplied = outcome == "applied"
	}
	if isApplied {
		curRow := row
		curRow.RowID = "runtime:config:current"
		curRow.ObjectKind = "config_audit"
		data.fallbackRows[curRow.RowID] = curRow
	}
	if hasReload {
		attRow := row
		attRow.RowID = "runtime:config:attempt"
		attRow.ObjectKind = "config_audit"
		data.fallbackRows[attRow.RowID] = attRow
	}
}

func applySessionImportEventToFallback(
	val json.RawMessage,
	row legacyObjectRow,
	data *journalScanData,
	lookupExisting func(string) (*legacyObjectRow, error),
) error {
	var ev struct {
		SessionID        string  `json:"session_id"`
		SourceInstanceID *string `json:"source_instance_id"`
		Revision         int64   `json:"revision"`
		Event            struct {
			Kind      string          `json:"kind"`
			Metadata  json.RawMessage `json:"metadata"`
			Decision  *string         `json:"decision"`
			BodyState string          `json:"body_state"`
		} `json:"event"`
	}
	if err := json.Unmarshal(val, &ev); err != nil || ev.SessionID == "" {
		return nil
	}
	sourceKey := ev.SessionID
	if ev.SourceInstanceID != nil && *ev.SourceInstanceID != "" {
		sourceKey = *ev.SourceInstanceID
	}
	rowID := "runtime:session_import:" + sourceKey

	existing, err := lookupExisting(rowID)
	if err != nil {
		return err
	}

	var cur map[string]any
	if existing != nil {
		if parsed, pErr := unmarshalJSONMapPreserveNumbers(unwrapValueOrRaw(existing.PayloadJSON)); pErr == nil && parsed != nil {
			cur = parsed
		}
	}

	switch ev.Event.Kind {
	case "metadata_observed":
		newMeta, pErr := unmarshalJSONMapPreserveNumbers(ev.Event.Metadata)
		if pErr != nil || newMeta == nil {
			return nil
		}
		if cur == nil {
			cur = map[string]any{
				"session_id":       ev.SessionID,
				"revision":         ev.Revision,
				"metadata":         newMeta,
				"access_decision":  nil,
				"body_state":       "not_imported",
				"source_event_seq": row.Seq,
			}
			if ev.SourceInstanceID != nil && *ev.SourceInstanceID != "" {
				cur["source_instance_id"] = *ev.SourceInstanceID
			}
		} else {
			oldMeta, _ := cur["metadata"].(map[string]any)
			sourceChanged := sessionMetadataSourceChanged(oldMeta, newMeta)
			hasRestrict := newMeta["repository_read_restrictions"] != nil
			wsKind, _ := newMeta["workspace_resolution_kind"].(string)
			oldAccess, _ := cur["access_decision"].(string)
			if (sourceChanged || (!hasRestrict && wsKind != "non_repository")) &&
				!(hasRestrict && oldAccess == "revoked") {
				cur["access_decision"] = nil
			}
			cur["revision"] = ev.Revision
			cur["metadata"] = newMeta
			cur["source_event_seq"] = row.Seq
		}
		if rid, _ := newMeta["resolved_repository_instance_id"].(string); rid != "" {
			row.RepositoryID = strPtr(rid)
		}
		if wid, _ := newMeta["resolved_worktree_instance_id"].(string); wid != "" {
			row.WorktreeID = strPtr(wid)
		}
	case "access_decision":
		if cur == nil || ev.Event.Decision == nil {
			return nil
		}
		cur["revision"] = ev.Revision
		cur["access_decision"] = *ev.Event.Decision
		cur["source_event_seq"] = row.Seq
	case "body_state_advanced":
		if cur == nil || ev.Event.BodyState == "" {
			return nil
		}
		cur["revision"] = ev.Revision
		cur["body_state"] = ev.Event.BodyState
		cur["source_event_seq"] = row.Seq
	default:
		return nil
	}

	encoded, err := json.Marshal(cur)
	if err != nil {
		return fmt.Errorf("migrate: marshal fallback session_import %q: %w", rowID, err)
	}
	outRow := row
	if existing != nil {
		if outRow.RepositoryID == nil {
			outRow.RepositoryID = existing.RepositoryID
		}
		if outRow.WorktreeID == nil {
			outRow.WorktreeID = existing.WorktreeID
		}
	}
	outRow.RowID = rowID
	outRow.ObjectKind = "session_import_current"
	outRow.SessionID = strPtr(ev.SessionID)
	outRow.PayloadJSON = encoded
	data.fallbackRows[rowID] = outRow
	return nil
}

func sessionMetadataSourceChanged(oldMeta, newMeta map[string]any) bool {
	if oldMeta == nil || newMeta == nil {
		return false
	}
	oldRev, _ := oldMeta["source_revision"].(string)
	newRev, _ := newMeta["source_revision"].(string)
	if oldRev != newRev {
		return true
	}
	oldSize, _ := jsonNumberInt64(oldMeta["file_size"])
	newSize, _ := jsonNumberInt64(newMeta["file_size"])
	if newSize < oldSize {
		return true
	}
	oldPath, _ := oldMeta["source_path"].(string)
	newPath, _ := newMeta["source_path"].(string)
	oldMtime, _ := jsonNumberInt64(oldMeta["file_mtime_us"])
	newMtime, _ := jsonNumberInt64(newMeta["file_mtime_us"])
	return newPath == oldPath && newSize == oldSize && oldMtime != newMtime
}

func applyRecallLedgerEventToFallback(
	val json.RawMessage,
	row legacyObjectRow,
	data *journalScanData,
	lookupExisting func(string) (*legacyObjectRow, error),
) error {
	var env struct {
		Kind    string          `json:"kind"`
		Need    json.RawMessage `json:"need"`
		Attempt json.RawMessage `json:"attempt"`
		Outcome json.RawMessage `json:"outcome"`
	}
	if err := json.Unmarshal(val, &env); err != nil {
		return nil
	}
	switch env.Kind {
	case "need_recorded":
		var hdr struct {
			RecallNeedID string  `json:"recall_need_id"`
			RevisionID   string  `json:"revision_id"`
			RepositoryID *string `json:"repository_id"`
			WorktreeID   *string `json:"worktree_id"`
			SessionID    string  `json:"session_id"`
		}
		if err := json.Unmarshal(env.Need, &hdr); err != nil || hdr.RecallNeedID == "" {
			return nil
		}
		outRow := row
		outRow.RowID = "runtime:recall_need:" + hdr.RecallNeedID
		outRow.ObjectKind = "recall_need"
		outRow.CurrentRevID = hdr.RevisionID
		if outRow.RepositoryID == nil {
			outRow.RepositoryID = hdr.RepositoryID
		}
		if outRow.WorktreeID == nil {
			outRow.WorktreeID = hdr.WorktreeID
		}
		if outRow.SessionID == nil && hdr.SessionID != "" {
			outRow.SessionID = strPtr(hdr.SessionID)
		}
		outRow.PayloadJSON = cloneBytes(env.Need)
		data.fallbackRows[outRow.RowID] = outRow
	case "presentation_attempt":
		var att struct {
			RecallNeedID          string `json:"recall_need_id"`
			PresentationAttemptID string `json:"presentation_attempt_id"`
			State                 string `json:"state"`
		}
		if err := json.Unmarshal(env.Attempt, &att); err != nil || att.RecallNeedID == "" {
			return nil
		}
		rowID := "runtime:recall_need:" + att.RecallNeedID
		existing, err := lookupExisting(rowID)
		if err != nil || existing == nil {
			return err
		}
		needMap, pErr := unmarshalJSONMapPreserveNumbers(unwrapRecallNeedPayload(existing.PayloadJSON))
		if pErr != nil || needMap == nil {
			return nil
		}
		switch att.State {
		case "claimed_for_boundary":
			needMap["delivery_state"] = string(model.RecallDeliveryClaimedForBoundary)
			if att.PresentationAttemptID != "" {
				needMap["active_presentation_attempt_id"] = att.PresentationAttemptID
			}
		case "failed_pre_emit":
			needMap["delivery_state"] = string(model.RecallDeliveryFailedPreEmit)
			needMap["active_presentation_attempt_id"] = nil
		case "emitted":
			needMap["delivery_state"] = string(model.RecallDeliveryEmitted)
		case "host_presented":
			needMap["delivery_state"] = string(model.RecallDeliveryHostPresented)
		case "presentation_unknown":
			needMap["delivery_state"] = string(model.RecallDeliveryPresentationUnknown)
		default:
			return nil
		}
		encoded, err := json.Marshal(needMap)
		if err != nil {
			return fmt.Errorf("migrate: marshal fallback recall_need %q: %w", rowID, err)
		}
		outRow := *existing
		outRow.Seq = row.Seq
		outRow.PayloadJSON = encoded
		data.fallbackRows[rowID] = outRow
	case "retrieval_outcome":
		var out struct {
			RecallNeedID string `json:"recall_need_id"`
			RequestID    string `json:"request_id"`
			State        string `json:"state"`
		}
		if err := json.Unmarshal(env.Outcome, &out); err != nil || out.RecallNeedID == "" {
			return nil
		}
		rowID := "runtime:recall_need:" + out.RecallNeedID
		existing, err := lookupExisting(rowID)
		if err != nil || existing == nil {
			return err
		}
		needMap, pErr := unmarshalJSONMapPreserveNumbers(unwrapRecallNeedPayload(existing.PayloadJSON))
		if pErr != nil || needMap == nil {
			return nil
		}
		switch out.State {
		case "claimed":
			needMap["agent_response"] = string(model.RecallResponseRetrievalClaimed)
			if out.RequestID != "" {
				needMap["active_retrieval_request_id"] = out.RequestID
			}
		case "returned":
			needMap["agent_response"] = string(model.RecallResponseRetrievalReturned)
		case "unknown":
			needMap["agent_response"] = string(model.RecallResponseRetrievalUnknown)
		default:
			return nil
		}
		encoded, err := json.Marshal(needMap)
		if err != nil {
			return fmt.Errorf("migrate: marshal fallback recall_need %q: %w", rowID, err)
		}
		outRow := *existing
		outRow.Seq = row.Seq
		outRow.PayloadJSON = encoded
		data.fallbackRows[rowID] = outRow
	}
	return nil
}

func unmarshalJSONMapPreserveNumbers(raw []byte) (map[string]any, error) {
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func jsonNumberInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	case float64:
		return int64(n), true
	case int64:
		return n, true
	default:
		return 0, false
	}
}
