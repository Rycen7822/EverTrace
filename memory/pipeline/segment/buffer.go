package segment

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/ncruces/go-sqlite3"

	"evertrace/core/config"
	"evertrace/core/model"
	"evertrace/memory/llm"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
)

type ImportGate struct {
	Rejected        bool
	ImportedAndIdle bool
}

func SessionImportGate(r store.Reader, sessionID string) (ImportGate, error) {
	if strings.TrimSpace(sessionID) == "" {
		return ImportGate{Rejected: true}, nil
	}
	imported := false
	activeRolloutBody := false
	rejected := false
	sourceKeys := make(map[string]struct{})
	err := sqlite.ForEach(r.Conn(), `
		SELECT source_key, body_state, access_decision, prospective_origin_closed
		FROM sessions
		WHERE session_id = ?
	`, func(stmt *sqlite3.Stmt) error {
		sourceKey := stmt.ColumnText(0)
		bodyState := stmt.ColumnText(1)
		accessDecision := ""
		if v := sqlite.ScanNullText(stmt, 2); v != nil {
			accessDecision = *v
		}
		originClosed := sqlite.ScanNullBool(stmt, 3)

		if isSessionEntryRejected(bodyState, accessDecision) {
			rejected = true
			return nil
		}
		sourceKeys[sourceKey] = struct{}{}
		if bodyState == "queued" || bodyState == "importing" {
			activeRolloutBody = true
		}
		finalBody := false
		switch bodyState {
		case "imported":
			finalBody = originClosed == nil || *originClosed
		case "partial":
			finalBody = originClosed != nil && *originClosed
		}
		if finalBody {
			imported = true
		}
		return nil
	}, sessionID)
	if err != nil {
		return ImportGate{}, fmt.Errorf("%w: query sessions: %v", ErrStore, err)
	}
	if rejected {
		return ImportGate{Rejected: true, ImportedAndIdle: false}, nil
	}

	if activeRolloutBody || !imported {
		return ImportGate{Rejected: false, ImportedAndIdle: false}, nil
	}

	activeImport, err := hasActiveSessionImportJob(r.Conn(), sessionID, sourceKeys)
	if err != nil {
		return ImportGate{}, err
	}
	return ImportGate{
		Rejected:        false,
		ImportedAndIdle: imported && !activeImport,
	}, nil
}

func isSessionEntryRejected(bodyState, accessDecision string) bool {
	return store.IsSessionBlocked(bodyState, accessDecision)
}

func hasActiveSessionImportJob(conn *sqlite3.Conn, sessionID string, sourceKeys map[string]struct{}) (bool, error) {
	rolloutPrefix := "session-rollout:" + sessionID + ":"
	piKey := "session-pi:" + sessionID
	agyKey := "session-agy:" + sessionID
	active := false
	err := sqlite.ForEach(conn, `
		SELECT idempotency_key
		FROM jobs
		WHERE kind = 'session_import_v1'
		  AND state IN ('queued', 'leased')
	`, func(stmt *sqlite3.Stmt) error {
		if active {
			return nil
		}
		tail, ok := strings.CutPrefix(stmt.ColumnText(0), "session_import:")
		if !ok {
			return nil
		}
		if tail == sessionID || tail == piKey || tail == agyKey || strings.HasPrefix(tail, rolloutPrefix) {
			active = true
			return nil
		}
		if _, found := sourceKeys[tail]; found {
			active = true
		}
		return nil
	})
	if err != nil {
		return false, fmt.Errorf("%w: query session_import_v1 jobs: %v", ErrStore, err)
	}
	return active, nil
}

func SessionHWMs(
	r store.Reader,
	sessionID string,
	recByObs map[string]store.SourceRecord,
) (map[streamKey]int64, map[string]struct{}, error) {
	hwm := make(map[streamKey]int64)
	committed := make(map[string]struct{})

	recordHWM := func(obsID string) {
		if rec, ok := recByObs[obsID]; ok {
			sk := streamKey{instanceID: rec.SourceInstanceID, revision: rec.SourceRevision}
			if cur, exists := hwm[sk]; !exists || rec.SourceSequence > cur {
				hwm[sk] = rec.SourceSequence
			}
		}
	}

	if err := sqlite.ForEach(r.Conn(), `
		SELECT e.payload_json
		FROM episode_sessions es
		JOIN work_episodes e ON e.episode_id = es.episode_id AND e.is_current = 1
		WHERE es.session_id = ?
		  AND e.lifecycle_status <> 'superseded'
	`, func(stmt *sqlite3.Stmt) error {
		var ep model.WorkEpisode
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &ep) == nil {
			for _, obsID := range ep.SourceObservationRefs {
				s := obsID.String()
				committed[s] = struct{}{}
				recordHWM(s)
			}
		}
		return nil
	}, sessionID); err != nil {
		return nil, nil, fmt.Errorf("%w: query episode_sessions: %v", ErrStore, err)
	}

	var opIDs []string
	if err := sqlite.ForEach(r.Conn(), `
		SELECT wb.episode_id, wb.payload_json
		FROM work_bindings wb
		JOIN work_episodes e ON e.episode_id = wb.episode_id AND e.is_current = 1 AND e.lifecycle_status <> 'superseded'
		WHERE wb.record_kind = 'work_binding'
		  AND wb.is_current = 1
		  AND wb.resolution_state = 'resolved'
		  AND wb.episode_id IS NOT NULL
	`, func(stmt *sqlite3.Stmt) error {
		var bp struct {
			OperationID string `json:"operation_id"`
		}
		if json.Unmarshal([]byte(stmt.ColumnText(1)), &bp) == nil && bp.OperationID != "" {
			opIDs = append(opIDs, bp.OperationID)
		}
		return nil
	}); err != nil {
		return nil, nil, fmt.Errorf("%w: query resolved work_bindings: %v", ErrStore, err)
	}

	if len(opIDs) > 0 {
		slices.Sort(opIDs)
		opIDs = slices.Compact(opIDs)
		for i := 0; i < len(opIDs); i += AdmissionChunkSize {
			end := min(i+AdmissionChunkSize, len(opIDs))
			chunk := opIDs[i:end]
			args := make([]any, len(chunk))
			for j, id := range chunk {
				args[j] = id
			}
			q := `SELECT payload_json FROM work_bindings
				WHERE record_kind = 'operation' AND is_current = 1
				  AND object_id IN (` + sqlite.Placeholders(len(chunk)) + `)`
			if err := sqlite.ForEach(r.Conn(), q, func(stmt *sqlite3.Stmt) error {
				var op struct {
					InputRefs  []string `json:"input_source_observation_refs"`
					ResultRefs []string `json:"result_source_observation_refs"`
				}
				if json.Unmarshal([]byte(stmt.ColumnText(0)), &op) == nil {
					for _, obsID := range op.InputRefs {
						if _, ok := recByObs[obsID]; ok {
							committed[obsID] = struct{}{}
							recordHWM(obsID)
						}
					}
					for _, obsID := range op.ResultRefs {
						if _, ok := recByObs[obsID]; ok {
							committed[obsID] = struct{}{}
							recordHWM(obsID)
						}
					}
				}
				return nil
			}, args...); err != nil {
				return nil, nil, fmt.Errorf("%w: query operations: %v", ErrStore, err)
			}
		}
	}

	return hwm, committed, nil
}

type CompatibleContainers struct {
	TaskID             model.TaskID
	WorkstreamID       model.WorkstreamID
	ExistingTask       *store.Task
	ExistingTaskBody   *TaskPayload
	ExistingWorkstream *store.Workstream
	ExistingWSBody     *WorkstreamPayload
}

func LoadCompatibleContainers(
	r store.Reader,
	sessionID string,
	repositoryID model.RepositoryID,
) (*CompatibleContainers, bool, error) {
	taskID, err := DeterministicSessionTaskID(sessionID)
	if err != nil {
		return nil, false, err
	}
	wsID, err := DeterministicSessionWorkstreamID(sessionID)
	if err != nil {
		return nil, false, err
	}

	out := &CompatibleContainers{
		TaskID:       taskID,
		WorkstreamID: wsID,
	}

	existingTask, err := queryCurrentTask(r.Conn(), taskID.String())
	if err != nil {
		return nil, false, err
	}
	if existingTask != nil {
		if isTerminalTaskLifecycle(existingTask.Lifecycle) {
			return nil, false, nil
		}
		var body TaskPayload
		if existingTask.PayloadJSON != "" && existingTask.PayloadJSON != "{}" && json.Unmarshal([]byte(existingTask.PayloadJSON), &body) == nil {
			if len(body.ScopeMemberships) > 0 {
				matchedRepo := false
				for _, m := range body.ScopeMemberships {
					if m.RepositoryInstanceID != nil && *m.RepositoryInstanceID == repositoryID {
						matchedRepo = true
						break
					}
				}
				if !matchedRepo {
					return nil, false, nil
				}
			}
			out.ExistingTaskBody = &body
		}
		out.ExistingTask = existingTask
	}

	existingWS, err := queryCurrentWorkstream(r.Conn(), wsID.String())
	if err != nil {
		return nil, false, err
	}
	if existingWS != nil {
		if isTerminalWorkstreamStatus(existingWS.Status) ||
			existingWS.TaskID != taskID.String() ||
			existingWS.RepositoryID == nil || *existingWS.RepositoryID != repositoryID.String() {
			return nil, false, nil
		}
		var body WorkstreamPayload
		if existingWS.PayloadJSON != "" && existingWS.PayloadJSON != "{}" && json.Unmarshal([]byte(existingWS.PayloadJSON), &body) == nil {
			out.ExistingWSBody = &body
		}
		out.ExistingWorkstream = existingWS
	}

	return out, true, nil
}

func isTerminalTaskLifecycle(lifecycle string) bool {
	switch lifecycle {
	case "completed", "abandoned", "superseded", "merged", "canceled", "closed":
		return true
	default:
		return false
	}
}

func isTerminalWorkstreamStatus(status string) bool {
	switch status {
	case "completed", "abandoned", "superseded", "canceled", "closed":
		return true
	default:
		return false
	}
}

func DeriveSessionBuffer(
	r store.Reader,
	sessionID string,
	cfg config.SessionSegmentationConfig,
) (*UncutBuffer, error) {
	if strings.TrimSpace(sessionID) == "" {
		return nil, nil
	}
	gate, err := SessionImportGate(r, sessionID)
	if err != nil {
		return nil, err
	}
	if gate.Rejected {
		return nil, nil
	}

	lister, ok := r.(interface {
		ListSourceRecordsBySession(string) ([]store.SourceRecord, error)
	})
	if !ok {
		return nil, fmt.Errorf("%w: reader does not support ListSourceRecordsBySession", ErrStore)
	}
	records, err := lister.ListSourceRecordsBySession(sessionID)
	if err != nil {
		return nil, fmt.Errorf("%w: list session source_records: %v", ErrStore, err)
	}
	if len(records) == 0 {
		return nil, nil
	}

	recByObs := make(map[string]store.SourceRecord, len(records))
	for _, rec := range records {
		recByObs[rec.SourceObservationID] = rec
	}

	hwmByStream, committedObs, err := SessionHWMs(r, sessionID, recByObs)
	if err != nil {
		return nil, err
	}

	isFinal := gate.ImportedAndIdle
	candidates := make([]store.SourceRecord, 0, len(records))
	for _, rec := range records {
		if RecordHasFinalMarker(rec) {
			isFinal = true
		}
		if rec.HasUnsupportedClass {
			continue
		}
		obsRole := model.ObservationRole(rec.ObservationRole)
		if obsRole == model.ObservationRoleStateProbe || obsRole == model.ObservationRoleLifecycle {
			continue
		}
		if _, done := committedObs[rec.SourceObservationID]; done {
			continue
		}
		sk := streamKey{instanceID: rec.SourceInstanceID, revision: rec.SourceRevision}
		if hwm, ok := hwmByStream[sk]; ok && rec.SourceSequence <= hwm {
			continue
		}
		candidates = append(candidates, rec)
	}
	if len(candidates) == 0 {
		return nil, nil
	}

	suppressed, err := SuppressedObservationSet(r.Conn(), candidates)
	if err != nil {
		return nil, err
	}

	var items []BufferItem
	var hasRepo bool
	var repoID model.RepositoryID
	worktreeSet := make(map[model.WorktreeID]struct{})
	var latestRecordedAtUS int64

	for _, rec := range candidates {
		if _, isSup := suppressed[rec.SourceObservationID]; isSup {
			continue
		}
		if rec.RepositoryID == nil || *rec.RepositoryID == "" || rec.WorktreeID == nil || *rec.WorktreeID == "" {
			continue
		}
		parsedRepo, err := model.ParseRepositoryID(*rec.RepositoryID)
		if err != nil {
			continue
		}
		parsedWT, err := model.ParseWorktreeID(*rec.WorktreeID)
		if err != nil {
			continue
		}
		if hasRepo {
			if parsedRepo != repoID {
				return nil, nil
			}
		} else {
			repoID = parsedRepo
			hasRepo = true
		}

		obsID, err := model.ParseSourceObservationID(rec.SourceObservationID)
		if err != nil {
			continue
		}
		kind, ok := classifyRecordItem(rec)
		if !ok {
			continue
		}
		worktreeSet[parsedWT] = struct{}{}
		if rec.RecordedAtUS > latestRecordedAtUS {
			latestRecordedAtUS = rec.RecordedAtUS
		}
		items = append(items, BufferItem{
			ObsID:            obsID,
			SourceInstanceID: rec.SourceInstanceID,
			SourceRevision:   rec.SourceRevision,
			SourceSequence:   rec.SourceSequence,
			UpdatedSeq:       rec.UpdatedSeq,
			EventTimeUS:      rec.EventTimeUS,
			RecordedAtUS:     rec.RecordedAtUS,
			RepositoryID:     parsedRepo,
			WorktreeID:       parsedWT,
			Kind:             kind,
			IsOtherRole:      model.ObservationRole(rec.ObservationRole) == model.ObservationRoleOther,
		})
	}

	if !hasRepo || len(items) == 0 {
		return nil, nil
	}

	blocked, err := store.IsRepositoryBlocked(r, repoID.String())
	if err != nil {
		return nil, err
	}
	if blocked {
		return nil, nil
	}

	_, compatible, err := LoadCompatibleContainers(r, sessionID, repoID)
	if err != nil {
		return nil, err
	}
	if !compatible {
		return nil, nil
	}

	SortSourceChronological(items, func(it *BufferItem) SourceOrderKey {
		return SourceOrderKey{
			SourceInstanceID: it.SourceInstanceID,
			SourceRevision:   it.SourceRevision,
			SourceSequence:   it.SourceSequence,
			EventTimeUS:      it.EventTimeUS,
			JournalSeq:       it.UpdatedSeq,
			ObsID:            it.ObsID,
		}
	})

	allMessages := collectBoundaryMessages(items)
	if len(allMessages) == 0 && !isFinal {
		return nil, nil
	}

	totalUncutMessages := len(allMessages)
	maxMessages := int(cfg.MaxBufferMessages)
	if maxMessages <= 0 {
		maxMessages = 32
	}
	limit := min(maxMessages, totalUncutMessages)

	keptMessages := 0
	approxJSONBytes := 0
	for i := 0; i < limit; i++ {
		entryBytes := len(allMessages[i].text) + 96
		if keptMessages > 0 && approxJSONBytes+entryBytes > BoundaryWindowMaxJSONBytes {
			break
		}
		approxJSONBytes += entryBytes
		keptMessages++
	}
	windowTruncatedByCap := keptMessages < totalUncutMessages
	if windowTruncatedByCap {
		itemLimit := allMessages[keptMessages].pos
		items = items[:itemLimit]
	}

	boundaryMessages := make([]llm.BoundaryMessageInput, 0, keptMessages)
	canonicalObs := make([]model.SourceObservationID, 0, keptMessages)
	messagePositions := make([]int, 0, keptMessages)
	for i := 0; i < keptMessages; i++ {
		pm := allMessages[i]
		messagePositions = append(messagePositions, pm.pos)
		canonicalObs = append(canonicalObs, pm.canonicalObsID)
		boundaryMessages = append(boundaryMessages, llm.BoundaryMessageInput{
			Idx:       uint32(i),
			Role:      pm.role,
			Timestamp: llm.FormatPromptTimestamp(pm.timestampUS),
			Text:      pm.text,
		})
	}

	if len(items) == 0 {
		return nil, nil
	}
	worktreeID := items[len(items)-1].WorktreeID
	var maxSourceSeq int64
	for i := range items {
		if items[i].SourceSequence > maxSourceSeq {
			maxSourceSeq = items[i].SourceSequence
		}
	}
	worktreeIDs := make([]model.WorktreeID, 0, len(worktreeSet))
	for wt := range worktreeSet {
		worktreeIDs = append(worktreeIDs, wt)
	}
	slices.Sort(worktreeIDs)

	return &UncutBuffer{
		SessionID:            sessionID,
		RepositoryID:         repoID,
		WorktreeID:           worktreeID,
		WorktreeIDs:          worktreeIDs,
		Items:                items,
		BoundaryMessages:     boundaryMessages,
		CanonicalMessageObs:  canonicalObs,
		MessagePositions:     messagePositions,
		TotalUncutMessages:   totalUncutMessages,
		WindowTruncatedByCap: windowTruncatedByCap,
		IsFinal:              isFinal,
		LatestRecordedAtUS:   latestRecordedAtUS,
		MaxSourceSequence:    maxSourceSeq,
	}, nil
}

type projectedMessage struct {
	pos            int
	role           string
	timestampUS    int64
	text           string
	isOtherRole    bool
	canonicalObsID model.SourceObservationID
}

// CollapseAdjacentMirrorPairs collapses adjacent 1-to-1 Codex mirror copies
// (event_msg Message vs response_item Other) when canPair returns true.
func CollapseAdjacentMirrorPairs[T any](
	items []T,
	canPair func(prev, cur *T) bool,
	merge func(prev *T, cur T),
) []T {
	out := make([]T, 0, len(items))
	paired := false
	for _, item := range items {
		if n := len(out); n > 0 && !paired && canPair(&out[n-1], &item) {
			merge(&out[n-1], item)
			paired = true
			continue
		}
		out = append(out, item)
		paired = false
	}
	return out
}

// Codex rollout logs emit adjacent mirror copies (event_msg Message vs response_item Other); collapse
// 1-to-1 pairs, preferring the Message obs ref while keeping prev.pos so cuts span both records.
func collectBoundaryMessages(items []BufferItem) []projectedMessage {
	raw := make([]projectedMessage, 0, len(items))
	for pos := range items {
		it := &items[pos]
		if !it.Kind.IsMessage {
			continue
		}
		raw = append(raw, projectedMessage{
			pos:            pos,
			role:           it.Kind.Role,
			timestampUS:    max(it.EventTimeUS, it.RecordedAtUS),
			text:           it.Kind.Text,
			isOtherRole:    it.IsOtherRole,
			canonicalObsID: it.ObsID,
		})
	}
	return CollapseAdjacentMirrorPairs(raw,
		func(prev, cur *projectedMessage) bool {
			return prev.role == cur.role && prev.text == cur.text && prev.isOtherRole != cur.isOtherRole
		},
		func(prev *projectedMessage, cur projectedMessage) {
			if prev.isOtherRole && !cur.isOtherRole {
				prev.canonicalObsID = cur.canonicalObsID
				prev.isOtherRole = false
			}
		},
	)
}

func SuppressedObservationSet(conn *sqlite3.Conn, recs []store.SourceRecord) (map[string]struct{}, error) {
	hashToObs := make(map[string][]string)
	hashes := make([]string, 0)
	for _, rec := range recs {
		if rec.SuppressionRefHash == nil || *rec.SuppressionRefHash == "" {
			continue
		}
		h := *rec.SuppressionRefHash
		if _, seen := hashToObs[h]; !seen {
			hashes = append(hashes, h)
		}
		hashToObs[h] = append(hashToObs[h], rec.SourceObservationID)
	}
	if len(hashes) == 0 {
		return nil, nil
	}

	suppressed := make(map[string]struct{})
	for i := 0; i < len(hashes); i += AdmissionChunkSize {
		end := min(i+AdmissionChunkSize, len(hashes))
		chunk := hashes[i:end]
		args := make([]any, len(chunk))
		for j, h := range chunk {
			args[j] = h
		}
		q := `SELECT ref_hash FROM suppression_hashes WHERE ref_hash IN (` + sqlite.Placeholders(len(chunk)) + `)`
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			for _, obsID := range hashToObs[stmt.ColumnText(0)] {
				suppressed[obsID] = struct{}{}
			}
			return nil
		}, args...); err != nil {
			return nil, fmt.Errorf("%w: query suppression_hashes: %v", ErrStore, err)
		}
	}
	return suppressed, nil
}

func AnyObservationSuppressedInDB(conn *sqlite3.Conn, obsIDs []model.SourceObservationID) (bool, error) {
	if len(obsIDs) == 0 {
		return false, nil
	}
	uniq := make([]string, 0, len(obsIDs))
	for _, id := range obsIDs {
		uniq = append(uniq, id.String())
	}
	slices.Sort(uniq)
	uniq = slices.Compact(uniq)

	for i := 0; i < len(uniq); i += AdmissionChunkSize {
		end := min(i+AdmissionChunkSize, len(uniq))
		chunk := uniq[i:end]
		args := make([]any, len(chunk))
		for j, id := range chunk {
			args[j] = id
		}
		q := `SELECT EXISTS (
			SELECT 1 FROM source_records sr
			JOIN suppression_hashes sh ON sh.ref_hash = sr.suppression_ref_hash
			WHERE sr.source_observation_id IN (` + sqlite.Placeholders(len(chunk)) + `)
		)`
		hit, err := sqlite.QuerySingleInt64(conn, q, args...)
		if err != nil {
			return false, fmt.Errorf("%w: query obs suppression: %v", ErrStore, err)
		}
		if hit != 0 {
			return true, nil
		}
	}
	return false, nil
}

func listDistinctReceiptSessions(conn *sqlite3.Conn) ([]string, error) {
	sessions, err := sqlite.QueryAll(conn, `
		SELECT DISTINCT source_session_ref
		FROM source_records
		WHERE source_session_ref <> ''
		ORDER BY source_session_ref ASC
	`, func(stmt *sqlite3.Stmt) (string, error) {
		return stmt.ColumnText(0), nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: list sessions: %v", ErrStore, err)
	}
	return sessions, nil
}

func queryCurrentTask(conn *sqlite3.Conn, taskID string) (*store.Task, error) {
	t, err := sqlite.QueryOne(conn, `
		SELECT revision_id, task_id, is_current, lifecycle, canonical_goal,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM tasks WHERE task_id = ? AND is_current = 1
	`, func(stmt *sqlite3.Stmt) (store.Task, error) {
		return store.Task{
			RevisionID:    stmt.ColumnText(0),
			TaskID:        stmt.ColumnText(1),
			IsCurrent:     sqlite.ScanBool(stmt, 2),
			Lifecycle:     stmt.ColumnText(3),
			CanonicalGoal: stmt.ColumnText(4),
			CreatedAtUS:   stmt.ColumnInt64(5),
			OccurredAtUS:  stmt.ColumnInt64(6),
			IngestedAtUS:  stmt.ColumnInt64(7),
			UpdatedSeq:    stmt.ColumnInt64(8),
			PayloadJSON:   stmt.ColumnText(9),
		}, nil
	}, taskID)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: query current task: %v", ErrStore, err)
	}
	return &t, nil
}

func queryCurrentWorkstream(conn *sqlite3.Conn, wsID string) (*store.Workstream, error) {
	ws, err := sqlite.QueryOne(conn, `
		SELECT revision_id, workstream_id, is_current, task_id, repository_id, worktree_id,
		       lifecycle_status, updated_seq, payload_json
		FROM work_episodes WHERE episode_id = ? AND is_current = 1 AND boundary_status = 'workstream'
	`, func(stmt *sqlite3.Stmt) (store.Workstream, error) {
		return store.Workstream{
			RevisionID:   stmt.ColumnText(0),
			WorkstreamID: stmt.ColumnText(1),
			IsCurrent:    sqlite.ScanBool(stmt, 2),
			TaskID:       stmt.ColumnText(3),
			RepositoryID: sqlite.ScanNullText(stmt, 4),
			WorktreeID:   sqlite.ScanNullText(stmt, 5),
			Status:       stmt.ColumnText(6),
			UpdatedSeq:   stmt.ColumnInt64(7),
			PayloadJSON:  stmt.ColumnText(8),
		}, nil
	}, wsID)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("%w: query current workstream: %v", ErrStore, err)
	}
	return &ws, nil
}
