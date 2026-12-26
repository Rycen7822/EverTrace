package migrate

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
)

func (m *migrator) migrateRecallAndJobsAndConfig() error {
	trigRows, err := m.queryPrefixRows("projection:recall_trigger:")
	if err != nil {
		return err
	}
	seenTriggerSrcRev := make(map[string]bool)
	for _, r := range trigRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var tr struct {
			ContractID       string  `json:"contract_id"`
			SourceRevisionID string  `json:"source_revision_id"`
			RepositoryID     *string `json:"repository_id"`
			WorktreeID       *string `json:"worktree_id"`
			TaskID           *string `json:"task_id"`
			SupportState     *string `json:"support_state"`
			SourceWatermark  int64   `json:"source_watermark"`
		}
		if err := json.Unmarshal(rawVal, &tr); err != nil {
			return fmt.Errorf("migrate: parse recall_trigger %q: %w", r.RowID, err)
		}
		if tr.ContractID == "" {
			tr.ContractID = strings.TrimPrefix(r.RowID, "projection:recall_trigger:")
		}
		if tr.RepositoryID == nil {
			tr.RepositoryID = r.RepositoryID
		}
		if tr.WorktreeID == nil {
			tr.WorktreeID = r.WorktreeID
		}
		if tr.TaskID == nil {
			tr.TaskID = r.TaskID
		}
		if tr.SupportState == nil {
			tr.SupportState = r.SupportState
		}
		if tr.SourceRevisionID == "" || m.deletedRevs[tr.SourceRevisionID] || m.purgedRevs[tr.SourceRevisionID] ||
			(m.useJournalFallback && m.nonCurrentAtomRevs[tr.SourceRevisionID]) ||
			m.isRepoPurged(tr.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(tr.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(tr.TaskID) || m.isTaskPurged(r.TaskID) {
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		if err := m.tx.UpsertRecallTrigger(store.RecallTrigger{
			ContractID:       tr.ContractID,
			SourceRevisionID: tr.SourceRevisionID,
			RepositoryID:     tr.RepositoryID,
			WorktreeID:       tr.WorktreeID,
			TaskID:           tr.TaskID,
			SupportState:     tr.SupportState,
			SourceWatermark:  tr.SourceWatermark,
			PayloadJSON:      string(rawVal),
		}); err != nil {
			return fmt.Errorf("migrate: upsert recall_trigger %s: %w", tr.ContractID, err)
		}
		seenTriggerSrcRev[tr.SourceRevisionID] = true
		m.report.Counts.RecallTriggers++
	}
	if m.useJournalFallback {
		if err := m.compileFallbackRecallTriggers(seenTriggerSrcRev); err != nil {
			return err
		}
	}

	needRows, err := m.queryPrefixRows("runtime:recall_need:")
	if err != nil {
		return err
	}
	liveNeedIDs := make(map[string]bool)
	for _, r := range needRows {
		rawVal := unwrapRecallNeedPayload(r.PayloadJSON)
		var n struct {
			RecallNeedID                string  `json:"recall_need_id"`
			RevisionID                  string  `json:"revision_id"`
			SessionID                   string  `json:"session_id"`
			ExecutionLaneID             string  `json:"execution_lane_id"`
			TaskID                      string  `json:"task_id"`
			WorkstreamID                string  `json:"workstream_id"`
			EpisodeRevisionID           string  `json:"episode_revision_id"`
			RepositoryID                *string `json:"repository_id"`
			WorktreeID                  *string `json:"worktree_id"`
			ObligationState             string  `json:"obligation_state"`
			DeliveryState               string  `json:"delivery_state"`
			AgentResponse               string  `json:"agent_response"`
			ActivePresentationAttemptID *string `json:"active_presentation_attempt_id"`
			ActiveRetrievalRequestID    *string `json:"active_retrieval_request_id"`
		}
		if err := json.Unmarshal(rawVal, &n); err != nil {
			return fmt.Errorf("migrate: parse recall_need %q: %w", r.RowID, err)
		}
		if n.RecallNeedID == "" || m.deletedRevs[n.RevisionID] || m.purgedRevs[n.RevisionID] ||
			m.purgedRevs[n.EpisodeRevisionID] ||
			m.isRepoPurged(n.RepositoryID) || m.isRepoPurged(r.RepositoryID) ||
			m.isWorktreePurged(n.WorktreeID) || m.isWorktreePurged(r.WorktreeID) ||
			m.purgedTasks[n.TaskID] || m.isTaskPurged(r.TaskID) ||
			m.purgedWorkstreams[n.WorkstreamID] || m.isWorkstreamPurged(r.WorkstreamID) {
			m.report.Counts.FilteredDeletedObjects++
			continue
		}
		downgradeDelivery := n.DeliveryState == string(model.RecallDeliveryClaimedForBoundary)
		downgradeResponse := n.AgentResponse == string(model.RecallResponseRetrievalClaimed)
		payloadJSON := string(rawVal)
		if downgradeDelivery || downgradeResponse {
			var payloadObj map[string]json.RawMessage
			if err := json.Unmarshal(rawVal, &payloadObj); err != nil || payloadObj == nil {
				return fmt.Errorf("migrate: parse recall_need payload object %q: %w", r.RowID, err)
			}
			if downgradeDelivery {
				n.DeliveryState = string(model.RecallDeliveryPresentationUnknown)
				payloadObj["delivery_state"] = json.RawMessage(`"presentation_unknown"`)
				if n.ActivePresentationAttemptID != nil && *n.ActivePresentationAttemptID != "" {
					rawAtt, err := json.Marshal(*n.ActivePresentationAttemptID)
					if err != nil {
						return fmt.Errorf("migrate: marshal active_presentation_attempt_id %q: %w", n.RecallNeedID, err)
					}
					payloadObj["active_presentation_attempt_id"] = rawAtt
				}
			}
			if downgradeResponse {
				n.AgentResponse = string(model.RecallResponseRetrievalUnknown)
				payloadObj["agent_response"] = json.RawMessage(`"retrieval_unknown"`)
				if n.ActiveRetrievalRequestID != nil && *n.ActiveRetrievalRequestID != "" {
					rawReq, err := json.Marshal(*n.ActiveRetrievalRequestID)
					if err != nil {
						return fmt.Errorf("migrate: marshal active_retrieval_request_id %q: %w", n.RecallNeedID, err)
					}
					payloadObj["active_retrieval_request_id"] = rawReq
				}
			}
			updatedPayload, err := json.Marshal(payloadObj)
			if err != nil {
				return fmt.Errorf("migrate: marshal downgraded recall_need %q: %w", n.RecallNeedID, err)
			}
			payloadJSON = string(updatedPayload)
		}
		if err := m.tx.UpsertRecallNeed(store.RecallNeed{
			RecallNeedID:                n.RecallNeedID,
			RevisionID:                  n.RevisionID,
			SessionID:                   n.SessionID,
			ExecutionLaneID:             n.ExecutionLaneID,
			TaskID:                      n.TaskID,
			WorkstreamID:                n.WorkstreamID,
			EpisodeRevisionID:           n.EpisodeRevisionID,
			RepositoryID:                n.RepositoryID,
			WorktreeID:                  n.WorktreeID,
			ObligationState:             n.ObligationState,
			DeliveryState:               n.DeliveryState,
			AgentResponse:               n.AgentResponse,
			ActivePresentationAttemptID: n.ActivePresentationAttemptID,
			ActiveRetrievalRequestID:    n.ActiveRetrievalRequestID,
			UpdatedSeq:                  r.Seq,
			PayloadJSON:                 payloadJSON,
		}); err != nil {
			return fmt.Errorf("migrate: upsert recall_need %s: %w", n.RecallNeedID, err)
		}
		liveNeedIDs[n.RecallNeedID] = true
		m.liveEntityIDs[n.RecallNeedID] = true
		m.report.Counts.RecallNeeds++
	}

	for _, ev := range m.jData.recallLedgerEvents {
		if !liveNeedIDs[ev.RecallNeedID] {
			continue
		}
		if _, err := m.tx.AppendRecallLedgerEvent(ev); err != nil {
			return fmt.Errorf("migrate: append recall_ledger_event %s: %w", ev.RecallNeedID, err)
		}
		m.report.Counts.RecallLedgerEvents++
	}

	jobRows, err := m.queryPrefixRows("runtime:job:")
	if err != nil {
		return err
	}
	for _, r := range jobRows {
		rawVal := unwrapValueOrRaw(r.PayloadJSON)
		var j struct {
			JobID             string          `json:"job_id"`
			IdempotencyKey    string          `json:"idempotency_key"`
			Kind              string          `json:"kind"`
			TargetRevision    string          `json:"target_revision"`
			TargetWatermark   int64           `json:"target_watermark"`
			TargetGeneration  int64           `json:"target_generation"`
			AlgorithmRevision string          `json:"algorithm_revision"`
			ModelID           *string         `json:"model_id"`
			Priority          int64           `json:"priority"`
			State             string          `json:"state"`
			Attempt           int64           `json:"attempt"`
			LeaseUntilUS      *int64          `json:"lease_until_us"`
			BackoffUntilUS    *int64          `json:"backoff_until_us"`
			ConfigHash        json.RawMessage `json:"config_hash"`
			Budget            json.RawMessage `json:"budget"`
			Terminal          json.RawMessage `json:"terminal"`
		}
		if err := json.Unmarshal(rawVal, &j); err != nil {
			return fmt.Errorf("migrate: parse job %q: %w", r.RowID, err)
		}
		if j.Kind == "phase_refinement_v1" || j.Kind == "procedure_review_v1" || j.Kind == "objects_projection" {
			continue
		}
		if m.isRepoPurged(r.RepositoryID) || m.isWorktreePurged(r.WorktreeID) ||
			m.isTaskPurged(r.TaskID) || m.isWorkstreamPurged(r.WorkstreamID) ||
			m.isPurgedOrDeletedRelationEndpoint(j.TargetRevision) {
			m.report.Counts.FilteredPurgedRepoRows++
			continue
		}
		if j.State == "leased" {
			j.State = "queued"
			j.LeaseUntilUS = nil
		}
		cfgHash := parse32ByteHash(j.ConfigHash)
		budgetJSON := "{}"
		if len(j.Budget) > 0 {
			budgetJSON = string(j.Budget)
		}
		var termJSON *string
		if len(j.Terminal) > 0 && string(j.Terminal) != "null" {
			s := string(j.Terminal)
			termJSON = &s
		}
		occ, _ := m.timesForSeq(r.Seq, 0)
		if err := m.tx.UpsertJob(store.Job{
			JobID:             j.JobID,
			IdempotencyKey:    j.IdempotencyKey,
			Kind:              j.Kind,
			TargetRevision:    j.TargetRevision,
			TargetWatermark:   j.TargetWatermark,
			TargetGeneration:  j.TargetGeneration,
			AlgorithmRevision: j.AlgorithmRevision,
			ModelID:           j.ModelID,
			Priority:          j.Priority,
			State:             j.State,
			Attempt:           j.Attempt,
			LeaseUntilUS:      j.LeaseUntilUS,
			BackoffUntilUS:    j.BackoffUntilUS,
			ConfigHash:        cfgHash,
			BudgetJSON:        budgetJSON,
			TerminalJSON:      termJSON,
			OccurredAtUS:      occ,
			UpdatedSeq:        r.Seq,
		}); err != nil {
			return fmt.Errorf("migrate: upsert job %s: %w", j.JobID, err)
		}
		m.report.Counts.Jobs++
	}

	if cur, err := m.queryExactRow("runtime:config:current"); err == nil && cur != nil {
		rawVal := unwrapValueOrRaw(cur.PayloadJSON)
		s := string(rawVal)
		m.configCurrentJSON = &s
		var cfg struct {
			ConfigVersion       int64           `json:"config_version"`
			EffectiveConfigHash json.RawMessage `json:"effective_config_hash"`
		}
		if json.Unmarshal(rawVal, &cfg) == nil {
			m.configVersion = cfg.ConfigVersion
			m.effectiveCfgHash = parse32ByteHash(cfg.EffectiveConfigHash)
		}
	}
	if att, err := m.queryExactRow("runtime:config:attempt"); err == nil && att != nil {
		s := string(unwrapValueOrRaw(att.PayloadJSON))
		m.configAttemptJSON = &s
	}

	return nil
}

func (m *migrator) migrateSourceRecords() error {
	if !m.includeRawEvidence {
		recCount, err := m.countPrefixRows("object:evidence:source_receipt:")
		if err != nil {
			return err
		}
		obsCount, err := m.countPrefixRows("object:evidence:source_observation:")
		if err != nil {
			return err
		}
		surfCount, err := m.countPrefixRows("projection:evidence_surface:")
		if err != nil {
			return err
		}
		m.report.Counts.SkippedRawEvidenceRows = recCount + obsCount + surfCount

		if len(m.referencedObsIDs) == 0 {
			return nil
		}
		obsIDs := make([]string, 0, len(m.referencedObsIDs))
		for id := range m.referencedObsIDs {
			obsIDs = append(obsIDs, id)
		}
		sort.Strings(obsIDs)
		for _, obsID := range obsIDs {
			obsRow, err := m.queryExactRow("object:evidence:source_observation:" + obsID)
			if err != nil {
				return err
			}
			if obsRow == nil {
				continue
			}
			obsVal := unwrapValueOrRaw(obsRow.PayloadJSON)
			var obsMeta struct {
				SourceReceiptRef string `json:"source_receipt_ref"`
			}
			if err := json.Unmarshal(obsVal, &obsMeta); err != nil || obsMeta.SourceReceiptRef == "" {
				continue
			}
			recRow, err := m.queryExactRow("object:evidence:source_receipt:" + obsMeta.SourceReceiptRef)
			if err != nil {
				return err
			}
			if recRow == nil {
				continue
			}
			surfRow, err := m.queryExactRow("projection:evidence_surface:" + obsID)
			if err != nil {
				return err
			}
			if err := m.insertMigratedSourceRecord(recRow, obsRow, surfRow); err != nil {
				return err
			}
		}
		return nil
	}

	if m.useJournalFallback && !m.overlayObjectRows {
		recRows, err := m.queryPrefixRows("object:evidence:source_receipt:")
		if err != nil {
			return err
		}
		for i := range recRows {
			if err := m.migrateReceiptRow(&recRows[i]); err != nil {
				return err
			}
		}
		return nil
	}

	seenReceipts := make(map[string]bool)
	prefix := "object:evidence:source_receipt:"
	upper := prefixUpperBound(prefix)
	cursor := prefix
	firstPage := true

	for {
		if err := m.ctx.Err(); err != nil {
			return err
		}
		var op string
		if firstPage {
			op = ">="
			firstPage = false
		} else {
			op = ">"
		}
		stmt, _, err := m.src.Prepare(fmt.Sprintf(`
			SELECT row_id, repository_id, worktree_id, task_id, session_id,
			       source_event_seq, typeof(payload_json), payload_json
			FROM object_rows
			WHERE row_id %s ? AND row_id < ?
			ORDER BY row_id ASC
			LIMIT ?
		`, op))
		if err != nil {
			return fmt.Errorf("migrate: prepare stream source_receipt: %w", err)
		}
		stmt.BindText(1, cursor)
		stmt.BindText(2, upper)
		stmt.BindInt64(3, rawEvidenceBatchSize)

		var batch []legacyObjectRow
		for stmt.Step() {
			seq, err := DecodeSeqBlob(stmt.ColumnRawBlob(5))
			if err != nil {
				stmt.Close()
				return fmt.Errorf("migrate: decode source_receipt seq: %w", err)
			}
			rawType := stmt.ColumnText(6)
			decoded, err := m.dec.Decode(rawType, readPayloadColumnBytes(stmt, rawType, 7))
			if err != nil {
				stmt.Close()
				return fmt.Errorf("migrate: decode source_receipt %q: %w", stmt.ColumnText(0), err)
			}
			batch = append(batch, legacyObjectRow{
				RowID:        stmt.ColumnText(0),
				RepositoryID: sqlite.ScanNullText(stmt, 1),
				WorktreeID:   sqlite.ScanNullText(stmt, 2),
				TaskID:       sqlite.ScanNullText(stmt, 3),
				SessionID:    sqlite.ScanNullText(stmt, 4),
				PayloadJSON:  decoded,
				Seq:          seq,
			})
		}
		stepErr := stmt.Err()
		stmt.Close()
		if stepErr != nil {
			return fmt.Errorf("migrate: step stream source_receipt: %w", stepErr)
		}
		if len(batch) == 0 {
			break
		}

		for i := range batch {
			recRow := &batch[i]
			cursor = recRow.RowID
			if m.overlayObjectRows {
				seenReceipts[recRow.RowID] = true
				if fb, ok := m.jData.fallbackRows[recRow.RowID]; ok && fb.Seq > recRow.Seq {
					cp := fb
					recRow = &cp
				}
			}
			if err := m.migrateReceiptRow(recRow); err != nil {
				return err
			}
		}

		if len(batch) < rawEvidenceBatchSize {
			break
		}
	}

	if m.overlayObjectRows {
		var extra []legacyObjectRow
		for rowID, r := range m.jData.fallbackRows {
			if strings.HasPrefix(rowID, prefix) && !seenReceipts[rowID] {
				extra = append(extra, r)
			}
		}
		sort.Slice(extra, func(i, j int) bool { return extra[i].RowID < extra[j].RowID })
		for i := range extra {
			if err := m.migrateReceiptRow(&extra[i]); err != nil {
				return err
			}
		}
	}
	return nil
}

func (m *migrator) migrateReceiptRow(recRow *legacyObjectRow) error {
	obsID := extractReceiptObservationID(recRow.PayloadJSON)
	if obsID == "" {
		return nil
	}
	obsRow, err := m.queryExactRow("object:evidence:source_observation:" + obsID)
	if err != nil || obsRow == nil {
		return err
	}
	surfRow, err := m.queryExactRow("projection:evidence_surface:" + obsID)
	if err != nil {
		return err
	}
	return m.insertMigratedSourceRecord(recRow, obsRow, surfRow)
}

func extractReceiptObservationID(payloadJSON []byte) string {
	rawVal := unwrapValueOrRaw(payloadJSON)
	var rec struct {
		SourceObservationID string `json:"source_observation_id"`
	}
	_ = json.Unmarshal(rawVal, &rec)
	return rec.SourceObservationID
}

func (m *migrator) insertMigratedSourceRecord(recRow, obsRow, surfRow *legacyObjectRow) error {
	recVal := unwrapValueOrRaw(recRow.PayloadJSON)
	obsVal := unwrapValueOrRaw(obsRow.PayloadJSON)

	var rec struct {
		SourceReceiptID      string `json:"source_receipt_id"`
		SourceObservationID  string `json:"source_observation_id"`
		SourceInstanceID     string `json:"source_instance_id"`
		SourceRevision       string `json:"source_revision"`
		SourceRecordIdentity string `json:"source_record_identity"`
		SourceSessionRef     string `json:"source_session_ref"`
		SourceKind           string `json:"source_kind"`
		IdentityDomain       string `json:"identity_domain"`
		ObservationRole      string `json:"observation_role"`
		ArchiveMode          string `json:"archive_mode"`
		SourceSequence       int64  `json:"source_sequence"`
		SourceSequenceOrigin *int64 `json:"source_sequence_origin"`
		CloseWatermark       *int64 `json:"close_watermark"`
		SourceByteRange      *struct {
			Start int64 `json:"start"`
			End   int64 `json:"end"`
		} `json:"source_byte_range"`
		CasRef           string          `json:"cas_ref"`
		ProtectedLength  int64           `json:"protected_length"`
		OriginalLength   int64           `json:"original_length"`
		EventTimeUS      int64           `json:"event_time_us"`
		RecordedAtUS     int64           `json:"recorded_at_us"`
		RepositoryID     *string         `json:"repository_instance_id"`
		WorktreeID       *string         `json:"worktree_instance_id"`
		TaskID           *string         `json:"task_id"`
		UnsupportedClass json.RawMessage `json:"unsupported_record_classification"`
		Lifecycle        json.RawMessage `json:"lifecycle"`
	}
	if err := json.Unmarshal(recVal, &rec); err != nil {
		return fmt.Errorf("migrate: parse source_receipt %q: %w", recRow.RowID, err)
	}
	if m.isRepoPurged(rec.RepositoryID) || m.isRepoPurged(recRow.RepositoryID) || m.isRepoPurged(obsRow.RepositoryID) ||
		m.isWorktreePurged(rec.WorktreeID) || m.isWorktreePurged(recRow.WorktreeID) || m.isWorktreePurged(obsRow.WorktreeID) ||
		m.isTaskPurged(rec.TaskID) || m.isTaskPurged(recRow.TaskID) || m.isTaskPurged(obsRow.TaskID) ||
		(surfRow != nil && (m.isRepoPurged(surfRow.RepositoryID) ||
			m.isWorktreePurged(surfRow.WorktreeID) || m.isTaskPurged(surfRow.TaskID))) {
		m.report.Counts.FilteredPurgedRepoRows++
		return nil
	}

	sessionRef := ""
	if recRow.SessionID != nil && *recRow.SessionID != "" {
		sessionRef = *recRow.SessionID
	} else if rec.SourceSessionRef != "" {
		sessionRef = rec.SourceSessionRef
		m.report.Counts.V4SessionIDFallbacks++
	}

	var byteStart, byteEnd *int64
	if rec.SourceByteRange != nil {
		s, e := rec.SourceByteRange.Start, rec.SourceByteRange.End
		byteStart, byteEnd = &s, &e
	}
	hasUnsupported := len(rec.UnsupportedClass) > 0 && string(rec.UnsupportedClass) != "null"
	hasLifecycle := len(rec.Lifecycle) > 0 && string(rec.Lifecycle) != "null"

	sr := store.SourceRecord{
		SourceObservationID:  rec.SourceObservationID,
		SourceReceiptID:      rec.SourceReceiptID,
		SourceInstanceID:     rec.SourceInstanceID,
		SourceRevision:       rec.SourceRevision,
		SourceRecordIdentity: rec.SourceRecordIdentity,
		SourceSessionRef:     sessionRef,
		SourceKind:           rec.SourceKind,
		ObservationRole:      rec.ObservationRole,
		ArchiveMode:          rec.ArchiveMode,
		SourceSequence:       rec.SourceSequence,
		SourceSequenceOrigin: rec.SourceSequenceOrigin,
		CloseWatermark:       rec.CloseWatermark,
		ByteStart:            byteStart,
		ByteEnd:              byteEnd,
		CasRef:               rec.CasRef,
		ProtectedLength:      rec.ProtectedLength,
		OriginalLength:       rec.OriginalLength,
		EventTimeUS:          rec.EventTimeUS,
		RecordedAtUS:         rec.RecordedAtUS,
		RepositoryID:         rec.RepositoryID,
		WorktreeID:           rec.WorktreeID,
		TaskID:               rec.TaskID,
		HasUnsupportedClass:  hasUnsupported,
		HasLifecycle:         hasLifecycle,
		IsWeakSessionImport:  model.EvidenceSourceKind(rec.SourceKind).IsSessionTranscript() && !hasLifecycle,
		UpdatedSeq:           recRow.Seq,
		ReceiptJSON:          string(recVal),
		ObservationJSON:      string(obsVal),
	}

	if surfRow != nil {
		surfVal := unwrapValueOrRaw(surfRow.PayloadJSON)
		var surf struct {
			ProtectedText           string `json:"protected_text"`
			SpanHash                string `json:"span_hash"`
			CanonicalizationVersion uint32 `json:"canonicalization_version"`
		}
		if err := json.Unmarshal(surfVal, &surf); err == nil && surf.ProtectedText != "" {
			sr.SurfaceText = strPtr(surf.ProtectedText)
			if surf.SpanHash != "" {
				sr.SurfaceSpanHash = strPtr(surf.SpanHash)
			}
			sSeq := surfRow.Seq
			sr.SurfaceSeq = &sSeq
			sJSON := string(surfVal)
			sr.SurfaceJSON = &sJSON
			if suppHash, err := computeSuppressionRefHash(
				rec.SourceKind,
				rec.IdentityDomain,
				rec.SourceRecordIdentity,
				surf.CanonicalizationVersion,
				surf.ProtectedText,
			); err == nil {
				sr.SuppressionRefHash = strPtr(suppHash)
			}
		}
	}

	if err := m.tx.UpsertSourceRecord(sr); err != nil {
		return fmt.Errorf("migrate: upsert source_record %s: %w", sr.SourceObservationID, err)
	}
	m.searchInputs.sourceRecords = append(m.searchInputs.sourceRecords, sr)
	m.report.Counts.SourceRecords++
	return nil
}
