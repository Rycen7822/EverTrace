package segment

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/ncruces/go-sqlite3"

	"evertrace/internal/config"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

// ImportGate summarizes whether a session is rejected or fully imported & idle.
type ImportGate struct {
	Rejected        bool
	ImportedAndIdle bool
}

// SessionImportGate checks sessions and active session_import_v1 jobs to
// determine whether sessionID is blocked/revoked or imported and idle.
func SessionImportGate(r store.Reader, sessionID string) (ImportGate, error) {
	if strings.TrimSpace(sessionID) == "" {
		return ImportGate{Rejected: true}, nil
	}
	stmt, _, err := r.Conn().Prepare(`
		SELECT source_key, body_state, access_decision, prospective_origin_closed
		FROM sessions
		WHERE session_id = ?
	`)
	if err != nil {
		return ImportGate{}, fmt.Errorf("%w: query sessions: %v", ErrStore, err)
	}
	defer stmt.Close()
	stmt.BindText(1, sessionID)

	imported := false
	activeRolloutBody := false
	sourceKeys := make(map[string]struct{})
	for stmt.Step() {
		sourceKey := stmt.ColumnText(0)
		bodyState := stmt.ColumnText(1)
		var accessDecision string
		if stmt.ColumnType(2) != sqlite3.NULL {
			accessDecision = stmt.ColumnText(2)
		}
		var hasOriginClosed bool
		var originClosed bool
		if stmt.ColumnType(3) != sqlite3.NULL {
			hasOriginClosed = true
			originClosed = stmt.ColumnInt64(3) != 0
		}

		if isSessionEntryRejected(bodyState, accessDecision) {
			return ImportGate{Rejected: true, ImportedAndIdle: false}, nil
		}
		sourceKeys[sourceKey] = struct{}{}
		if bodyState == "queued" || bodyState == "importing" {
			activeRolloutBody = true
		}
		finalBody := false
		switch bodyState {
		case "imported":
			finalBody = !hasOriginClosed || originClosed
		case "partial":
			finalBody = hasOriginClosed && originClosed
		}
		if finalBody {
			imported = true
		}
	}
	if err := stmt.Err(); err != nil {
		return ImportGate{}, fmt.Errorf("%w: scan sessions: %v", ErrStore, err)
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
	switch bodyState {
	case "blocked_untrusted", "blocked_unapproved", "blocked_scope_unresolved":
		return true
	}
	return accessDecision == "revoked"
}

func hasActiveSessionImportJob(conn *sqlite3.Conn, sessionID string, sourceKeys map[string]struct{}) (bool, error) {
	stmt, _, err := conn.Prepare(`
		SELECT idempotency_key
		FROM jobs
		WHERE kind = 'session_import_v1'
		  AND state IN ('queued', 'leased')
	`)
	if err != nil {
		return false, fmt.Errorf("%w: query session_import_v1 jobs: %v", ErrStore, err)
	}
	defer stmt.Close()

	rolloutPrefix := "session-rollout:" + sessionID + ":"
	piKey := "session-pi:" + sessionID
	agyKey := "session-agy:" + sessionID
	for stmt.Step() {
		idem := stmt.ColumnText(0)
		tail, ok := strings.CutPrefix(idem, "session_import:")
		if !ok {
			continue
		}
		if tail == sessionID || tail == piKey || tail == agyKey || strings.HasPrefix(tail, rolloutPrefix) {
			return true, nil
		}
		if _, found := sourceKeys[tail]; found {
			return true, nil
		}
	}
	if err := stmt.Err(); err != nil {
		return false, fmt.Errorf("%w: scan session_import_v1 jobs: %v", ErrStore, err)
	}
	return false, nil
}

// SessionHWMs computes per-stream (source_instance_id, source_revision) -> max(source_sequence)
// and the explicit committed observation set across all non-superseded episodes
// and resolved work_bindings for sessionID.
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

	// 1. All non-superseded current work_episodes linked to sessionID.
	epStmt, _, err := r.Conn().Prepare(`
		SELECT e.episode_id, e.payload_json
		FROM episode_sessions es
		JOIN work_episodes e ON e.episode_id = es.episode_id AND e.is_current = 1
		WHERE es.session_id = ?
		  AND e.lifecycle_status <> 'superseded'
	`)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: query episode_sessions: %v", ErrStore, err)
	}
	epStmt.BindText(1, sessionID)

	liveEpisodeIDs := make(map[string]struct{})
	for epStmt.Step() {
		epID := epStmt.ColumnText(0)
		payloadJSON := epStmt.ColumnText(1)
		liveEpisodeIDs[epID] = struct{}{}

		var ep model.WorkEpisode
		if json.Unmarshal([]byte(payloadJSON), &ep) == nil {
			for _, obsID := range ep.SourceObservationRefs {
				s := obsID.String()
				committed[s] = struct{}{}
				recordHWM(s)
			}
		}
	}
	epErr := epStmt.Err()
	epStmt.Close()
	if epErr != nil {
		return nil, nil, fmt.Errorf("%w: scan episode_sessions: %v", ErrStore, epErr)
	}

	// 2. Also inspect resolved work_bindings -> operations whose episode is live.
	bindStmt, _, err := r.Conn().Prepare(`
		SELECT wb.episode_id, wb.payload_json
		FROM work_bindings wb
		JOIN work_episodes e ON e.episode_id = wb.episode_id AND e.is_current = 1 AND e.lifecycle_status <> 'superseded'
		WHERE wb.record_kind = 'work_binding'
		  AND wb.is_current = 1
		  AND wb.resolution_state = 'resolved'
		  AND wb.episode_id IS NOT NULL
	`)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: query resolved work_bindings: %v", ErrStore, err)
	}
	var opIDs []string
	for bindStmt.Step() {
		payloadJSON := bindStmt.ColumnText(1)
		var bp struct {
			OperationID string `json:"operation_id"`
		}
		if json.Unmarshal([]byte(payloadJSON), &bp) == nil && bp.OperationID != "" {
			opIDs = append(opIDs, bp.OperationID)
		}
	}
	bindErr := bindStmt.Err()
	bindStmt.Close()
	if bindErr != nil {
		return nil, nil, fmt.Errorf("%w: scan work_bindings: %v", ErrStore, bindErr)
	}

	if len(opIDs) > 0 {
		slices.Sort(opIDs)
		opIDs = slices.Compact(opIDs)
		for i := 0; i < len(opIDs); i += AdmissionChunkSize {
			end := min(i+AdmissionChunkSize, len(opIDs))
			chunk := opIDs[i:end]
			opStmt, _, err := r.Conn().Prepare(`
				SELECT payload_json
				FROM work_bindings
				WHERE record_kind = 'operation'
				  AND is_current = 1
				  AND object_id IN (` + sqlPlaceholders(len(chunk)) + `)
			`)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: query operations: %v", ErrStore, err)
			}
			for j, id := range chunk {
				opStmt.BindText(j+1, id)
			}
			for opStmt.Step() {
				var op struct {
					InputRefs  []string `json:"input_source_observation_refs"`
					ResultRefs []string `json:"result_source_observation_refs"`
				}
				if json.Unmarshal([]byte(opStmt.ColumnText(0)), &op) == nil {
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
			}
			opErr := opStmt.Err()
			opStmt.Close()
			if opErr != nil {
				return nil, nil, fmt.Errorf("%w: scan operations: %v", ErrStore, opErr)
			}
		}
	}

	return hwm, committed, nil
}

// CompatibleContainers holds deterministic task/workstream IDs and any existing
// compatible current DB rows.
type CompatibleContainers struct {
	TaskID             model.TaskID
	WorkstreamID       model.WorkstreamID
	ExistingTask       *store.Task
	ExistingTaskBody   *TaskPayload
	ExistingWorkstream *store.Workstream
	ExistingWSBody     *WorkstreamPayload
}

// LoadCompatibleContainers validates that existing deterministic task/workstream
// containers (if any) are non-terminal and belong to repositoryID.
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

// DeriveSessionBuffer loads uncut source_records for sessionID, enforces cross-repo
// fail-closed isolation (skipping unattributed prefixes), applies multi-stream
// chronological ordering, Codex adjacent mirror deduplication, wrapper stripping,
// and the 96 KiB / MaxBufferMessages boundary window cap.
func DeriveSessionBuffer(
	r store.Reader,
	cas CASReader,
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

	records, err := listSessionSourceRecords(r.Conn(), sessionID)
	if err != nil {
		return nil, err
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
		// Unattributed prefix events (missing repo_id or worktree_id) are skipped
		// and MUST NOT block attributed subsequent records.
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
		// Fail-closed cross-repository check: if uncut records span > 1 repo, refuse to cut.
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
		kind, ok := classifyRecordItem(rec, cas)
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

	blocked, err := IsRepositoryBlockedInDB(r.Conn(), repoID.String())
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
	paired         bool
	canonicalObsID model.SourceObservationID
}

// collectBoundaryMessages extracts conversational messages from items and
// deduplicates adjacent Codex mirror copies (event_msg ObservationRole::Message
// vs response_item ObservationRole::Other), preferring the canonical Message obs: ref.
func collectBoundaryMessages(items []BufferItem) []projectedMessage {
	messages := make([]projectedMessage, 0, len(items))
	for pos := range items {
		it := &items[pos]
		if !it.Kind.IsMessage {
			continue
		}
		if n := len(messages); n > 0 {
			prev := &messages[n-1]
			if !prev.paired && prev.role == it.Kind.Role && prev.text == it.Kind.Text && prev.isOtherRole != it.IsOtherRole {
				// Prefer canonical ObservationRole::Message obs: ref while preserving
				// prev.pos so the cut slice encompasses both mirror records.
				if prev.isOtherRole && !it.IsOtherRole {
					prev.canonicalObsID = it.ObsID
					prev.isOtherRole = false
				}
				prev.paired = true
				continue
			}
		}
		ts := max(it.EventTimeUS, it.RecordedAtUS)
		messages = append(messages, projectedMessage{
			pos:            pos,
			role:           it.Kind.Role,
			timestampUS:    ts,
			text:           it.Kind.Text,
			isOtherRole:    it.IsOtherRole,
			canonicalObsID: it.ObsID,
		})
	}
	return messages
}

// SuppressedObservationSet returns the set of obs IDs from recs whose
// suppression_ref_hash is recorded in suppression_hashes.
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
		stmt, _, err := conn.Prepare(`SELECT ref_hash FROM suppression_hashes WHERE ref_hash IN (` + sqlPlaceholders(len(chunk)) + `)`)
		if err != nil {
			return nil, fmt.Errorf("%w: query suppression_hashes: %v", ErrStore, err)
		}
		for j, h := range chunk {
			stmt.BindText(j+1, h)
		}
		for stmt.Step() {
			h := stmt.ColumnText(0)
			for _, obsID := range hashToObs[h] {
				suppressed[obsID] = struct{}{}
			}
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return nil, fmt.Errorf("%w: scan suppression_hashes: %v", ErrStore, stepErr)
		}
	}
	return suppressed, nil
}

// AnyObservationSuppressedInDB returns true if any obsID in obsIDs has a
// suppression_ref_hash present in suppression_hashes.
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
		stmt, _, err := conn.Prepare(`
			SELECT 1
			FROM source_records sr
			JOIN suppression_hashes sh ON sh.ref_hash = sr.suppression_ref_hash
			WHERE sr.source_observation_id IN (` + sqlPlaceholders(len(chunk)) + `)
			LIMIT 1
		`)
		if err != nil {
			return false, fmt.Errorf("%w: query obs suppression: %v", ErrStore, err)
		}
		for j, id := range chunk {
			stmt.BindText(j+1, id)
		}
		hit := stmt.Step()
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return false, fmt.Errorf("%w: scan obs suppression: %v", ErrStore, stepErr)
		}
		if hit {
			return true, nil
		}
	}
	return false, nil
}

// IsRepositoryBlockedInDB reports whether repoID is purged, user_disabled, or trust_revoked.
func IsRepositoryBlockedInDB(conn *sqlite3.Conn, repoID string) (bool, error) {
	if repoID == "" {
		return true, nil
	}
	pStmt, _, err := conn.Prepare(`SELECT 1 FROM scope_purges WHERE repository_id = ? LIMIT 1`)
	if err != nil {
		return false, fmt.Errorf("%w: query scope_purges: %v", ErrStore, err)
	}
	pStmt.BindText(1, repoID)
	purged := pStmt.Step()
	pErr := pStmt.Err()
	pStmt.Close()
	if pErr != nil {
		return false, fmt.Errorf("%w: scan scope_purges: %v", ErrStore, pErr)
	}
	if purged {
		return true, nil
	}

	rStmt, _, err := conn.Prepare(`SELECT user_disabled, trust_revoked FROM repositories WHERE repository_id = ?`)
	if err != nil {
		return false, fmt.Errorf("%w: query repositories: %v", ErrStore, err)
	}
	defer rStmt.Close()
	rStmt.BindText(1, repoID)
	if !rStmt.Step() {
		return false, rStmt.Err()
	}
	return rStmt.ColumnInt64(0) != 0 || rStmt.ColumnInt64(1) != 0, nil
}

func listDistinctReceiptSessions(conn *sqlite3.Conn) ([]string, error) {
	stmt, _, err := conn.Prepare(`
		SELECT DISTINCT source_session_ref
		FROM source_records
		WHERE source_session_ref <> ''
		ORDER BY source_session_ref ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("%w: list sessions: %v", ErrStore, err)
	}
	defer stmt.Close()
	var sessions []string
	for stmt.Step() {
		sessions = append(sessions, stmt.ColumnText(0))
	}
	if err := stmt.Err(); err != nil {
		return nil, fmt.Errorf("%w: scan sessions: %v", ErrStore, err)
	}
	return sessions, nil
}

func listSessionSourceRecords(conn *sqlite3.Conn, sessionID string) ([]store.SourceRecord, error) {
	stmt, _, err := conn.Prepare(`
		SELECT source_observation_id, source_receipt_id, source_instance_id, source_revision,
		       source_record_identity, source_session_ref, source_kind, observation_role, archive_mode,
		       source_sequence, source_sequence_origin, close_watermark, byte_start, byte_end,
		       cas_ref, protected_length, original_length, event_time_us, recorded_at_us,
		       repository_id, worktree_id, task_id,
		       has_unsupported_class, has_lifecycle, is_weak_session_import,
		       surface_text, surface_span_hash, suppression_ref_hash, surface_seq,
		       updated_seq, receipt_json, observation_json, surface_json
		FROM source_records
		WHERE source_session_ref = ?
		ORDER BY updated_seq ASC, source_observation_id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("%w: prepare session source_records: %v", ErrStore, err)
	}
	defer stmt.Close()
	stmt.BindText(1, sessionID)

	out := make([]store.SourceRecord, 0)
	for stmt.Step() {
		out = append(out, scanSourceRecordRow(stmt))
	}
	if err := stmt.Err(); err != nil {
		return nil, fmt.Errorf("%w: scan session source_records: %v", ErrStore, err)
	}
	return out, nil
}

// ScanSourceRecordRow scans all 33 standard columns of source_records.
func ScanSourceRecordRow(stmt *sqlite3.Stmt) store.SourceRecord {
	return scanSourceRecordRow(stmt)
}

func scanSourceRecordRow(stmt *sqlite3.Stmt) store.SourceRecord {
	return store.SourceRecord{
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
		SourceSequenceOrigin: colNullInt64(stmt, 10),
		CloseWatermark:       colNullInt64(stmt, 11),
		ByteStart:            colNullInt64(stmt, 12),
		ByteEnd:              colNullInt64(stmt, 13),
		CasRef:               stmt.ColumnText(14),
		ProtectedLength:      stmt.ColumnInt64(15),
		OriginalLength:       stmt.ColumnInt64(16),
		EventTimeUS:          stmt.ColumnInt64(17),
		RecordedAtUS:         stmt.ColumnInt64(18),
		RepositoryID:         colNullText(stmt, 19),
		WorktreeID:           colNullText(stmt, 20),
		TaskID:               colNullText(stmt, 21),
		HasUnsupportedClass:  stmt.ColumnInt64(22) != 0,
		HasLifecycle:         stmt.ColumnInt64(23) != 0,
		IsWeakSessionImport:  stmt.ColumnInt64(24) != 0,
		SurfaceText:          colNullText(stmt, 25),
		SurfaceSpanHash:      colNullText(stmt, 26),
		SuppressionRefHash:   colNullText(stmt, 27),
		SurfaceSeq:           colNullInt64(stmt, 28),
		UpdatedSeq:           stmt.ColumnInt64(29),
		ReceiptJSON:          stmt.ColumnText(30),
		ObservationJSON:      stmt.ColumnText(31),
		SurfaceJSON:          colNullText(stmt, 32),
	}
}

func queryCurrentTask(conn *sqlite3.Conn, taskID string) (*store.Task, error) {
	stmt, _, err := conn.Prepare(`
		SELECT revision_id, task_id, is_current, lifecycle, canonical_goal,
		       created_at_us, occurred_at_us, ingested_at_us, updated_seq, payload_json
		FROM tasks WHERE task_id = ? AND is_current = 1
	`)
	if err != nil {
		return nil, fmt.Errorf("%w: query current task: %v", ErrStore, err)
	}
	defer stmt.Close()
	stmt.BindText(1, taskID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, fmt.Errorf("%w: scan current task: %v", ErrStore, err)
		}
		return nil, nil
	}
	t := store.Task{
		RevisionID:    stmt.ColumnText(0),
		TaskID:        stmt.ColumnText(1),
		IsCurrent:     stmt.ColumnInt64(2) != 0,
		Lifecycle:     stmt.ColumnText(3),
		CanonicalGoal: stmt.ColumnText(4),
		CreatedAtUS:   stmt.ColumnInt64(5),
		OccurredAtUS:  stmt.ColumnInt64(6),
		IngestedAtUS:  stmt.ColumnInt64(7),
		UpdatedSeq:    stmt.ColumnInt64(8),
		PayloadJSON:   stmt.ColumnText(9),
	}
	return &t, nil
}

func queryCurrentWorkstream(conn *sqlite3.Conn, wsID string) (*store.Workstream, error) {
	stmt, _, err := conn.Prepare(`
		SELECT revision_id, workstream_id, is_current, task_id, repository_id, worktree_id,
		       status, updated_seq, payload_json
		FROM workstreams WHERE workstream_id = ? AND is_current = 1
	`)
	if err != nil {
		return nil, fmt.Errorf("%w: query current workstream: %v", ErrStore, err)
	}
	defer stmt.Close()
	stmt.BindText(1, wsID)
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return nil, fmt.Errorf("%w: scan current workstream: %v", ErrStore, err)
		}
		return nil, nil
	}
	ws := store.Workstream{
		RevisionID:   stmt.ColumnText(0),
		WorkstreamID: stmt.ColumnText(1),
		IsCurrent:    stmt.ColumnInt64(2) != 0,
		TaskID:       stmt.ColumnText(3),
		RepositoryID: colNullText(stmt, 4),
		WorktreeID:   colNullText(stmt, 5),
		Status:       stmt.ColumnText(6),
		UpdatedSeq:   stmt.ColumnInt64(7),
		PayloadJSON:  stmt.ColumnText(8),
	}
	return &ws, nil
}

func sqlPlaceholders(n int) string {
	if n <= 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(n*2 - 1)
	b.WriteByte('?')
	for i := 1; i < n; i++ {
		b.WriteString(",?")
	}
	return b.String()
}

func colNullText(stmt *sqlite3.Stmt, col int) *string {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	s := stmt.ColumnText(col)
	return &s
}

func colNullInt64(stmt *sqlite3.Stmt, col int) *int64 {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return nil
	}
	v := stmt.ColumnInt64(col)
	return &v
}
