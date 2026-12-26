package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"evertrace/core/model"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

type ForgetObjectRequest struct {
	TargetKind                    string
	TargetID                      string
	PurgeJobID                    string
	Guards                        model.ObjectDeletionGuards
	ExactRevisionIDs              []string
	CandidateSuppressionRefHashes []string
	RecordedAtUS                  int64
	PayloadJSON                   string
}

type ForgetObjectResult struct {
	DeletionGeneration  int64
	PurgeJobID          string
	ExactRevisionIDs    []string
	SuppressedRefHashes []string
	SharedSourceCount   int
	CascadedContracts   []string
	CascadedProcedures  []string
	DeletedSearchDocs   int
}

func (s *Store) ForgetObject(ctx context.Context, req ForgetObjectRequest) (*ForgetObjectResult, error) {
	var res *ForgetObjectResult
	err := s.WithWriteTx(ctx, func(tx *Tx) error {
		var txErr error
		res, txErr = tx.ForgetObject(req)
		return txErr
	})
	return res, err
}

func (tx *Tx) ForgetObject(req ForgetObjectRequest) (*ForgetObjectResult, error) {
	switch req.TargetKind {
	case "atom", "procedure", "core_membership":
	default:
		return nil, fmt.Errorf("%w: unsupported forget target_kind %q", ErrInvalidInput, req.TargetKind)
	}
	if req.TargetID == "" {
		return nil, fmt.Errorf("%w: empty forget target_id", ErrInvalidInput)
	}
	purgeJobID := req.PurgeJobID
	if purgeJobID == "" {
		u, err := uuid.NewV7()
		if err != nil {
			return nil, err
		}
		purgeJobID = u.String()
	}
	recordedAt := req.RecordedAtUS
	if recordedAt == 0 && tx.store != nil {
		recordedAt = tx.store.nowUS()
	}
	payloadJSON := req.PayloadJSON
	if payloadJSON == "" {
		payloadJSON = `{}`
	}

	gen, err := bumpObjectDeletionGeneration(tx.conn)
	if err != nil {
		return nil, err
	}

	res, err := applyObjectForgetInConn(tx.conn, tx.seq, gen, purgeJobID, recordedAt, payloadJSON, req)
	if err != nil {
		return nil, err
	}
	tx.MarkVectorsDirty()
	return res, nil
}

func bumpObjectDeletionGeneration(conn *sqlite3.Conn) (int64, error) {
	return bumpStoreMetaCounter(conn, "object_deletion_generation")
}

func bumpScopePurgeGeneration(conn *sqlite3.Conn) (int64, error) {
	return bumpStoreMetaCounter(conn, "scope_purge_generation")
}

func applyObjectForgetInConn(
	conn *sqlite3.Conn,
	seq int64,
	deletionGen int64,
	purgeJobID string,
	recordedAtUS int64,
	payloadJSON string,
	req ForgetObjectRequest,
) (*ForgetObjectResult, error) {
	revSet := make(map[string]struct{})
	for _, r := range req.ExactRevisionIDs {
		if r != "" {
			revSet[r] = struct{}{}
		}
	}
	var revQuery string
	switch req.TargetKind {
	case "atom":
		revQuery = `SELECT revision_id FROM atoms WHERE atom_id = ?`
	case "procedure":
		revQuery = `SELECT revision_id FROM procedures WHERE procedure_id = ?`
	case "core_membership":
		revQuery = `SELECT membership_revision_id FROM core_memberships WHERE core_membership_id = ?`
	}
	existingRevs, err := queryStringColumn(conn, revQuery, req.TargetID)
	if err != nil {
		return nil, err
	}
	for _, r := range existingRevs {
		revSet[r] = struct{}{}
	}
	revs := sortedKeys(revSet)

	allTargetIDs := make([]string, 0, len(revs)+1)
	allTargetIDs = append(allTargetIDs, req.TargetID)
	allTargetIDs = append(allTargetIDs, revs...)

	candHashSet := make(map[string]struct{})
	for _, h := range req.CandidateSuppressionRefHashes {
		if h != "" {
			candHashSet[h] = struct{}{}
		}
	}
	docHashes, err := queryStringColumn(conn,
		`SELECT DISTINCT suppression_ref_hash FROM search_docs
		 WHERE suppression_ref_hash IS NOT NULL
		   AND (source_ref = ? OR doc_id IN (`+placeholders(len(allTargetIDs))+`) OR candidate_id IN (`+placeholders(len(allTargetIDs))+`))`,
		append(append([]any{req.TargetID}, stringsToAny(allTargetIDs)...), stringsToAny(allTargetIDs)...)...,
	)
	if err != nil {
		return nil, err
	}
	for _, h := range docHashes {
		candHashSet[h] = struct{}{}
	}
	if len(allTargetIDs) > 0 {
		obsHashes, err := queryStringColumn(conn,
			`SELECT DISTINCT sr.suppression_ref_hash
			 FROM relations rel
			 JOIN source_records sr ON sr.source_observation_id = rel.target_id
			 WHERE rel.relation_kind = 'atom_from_source_observation'
			   AND rel.source_id IN (`+placeholders(len(allTargetIDs))+`)
			   AND sr.suppression_ref_hash IS NOT NULL`,
			stringsToAny(allTargetIDs)...,
		)
		if err != nil {
			return nil, err
		}
		for _, h := range obsHashes {
			candHashSet[h] = struct{}{}
		}
	}

	var suppressedHashes []string
	sharedCount := 0
	for _, h := range sortedKeys(candHashSet) {
		shared, err := isSuppressionHashSharedWithSurvivor(conn, h, req.TargetID, allTargetIDs)
		if err != nil {
			return nil, err
		}
		if shared {
			sharedCount++
			continue
		}
		if err := execSQL(conn, `
			INSERT INTO suppression_hashes (ref_hash, target_kind, target_id)
			VALUES (?, ?, ?)
			ON CONFLICT(ref_hash) DO NOTHING
		`, h, req.TargetKind, req.TargetID); err != nil {
			return nil, err
		}
		suppressedHashes = append(suppressedHashes, h)
	}

	cascadedContracts, cascadedProcs, err := applyForgetDownstreamCascades(conn, seq, recordedAtUS, req.TargetID, allTargetIDs)
	if err != nil {
		return nil, err
	}

	var delCoreIDs, delCoreRevIDs, delCoreSCRefs []string
	switch req.TargetKind {
	case "atom":
		if err := execSQL(conn, `DELETE FROM atoms WHERE atom_id = ?`, req.TargetID); err != nil {
			return nil, err
		}
		if len(revs) > 0 {
			if err := forEachChunk(revs, 256, func(chunk []string) error {
				ids, mRevs, scs, err := queryStringTriples(conn, `
					SELECT core_membership_id, membership_revision_id, support_contract_ref
					FROM core_memberships
					WHERE atom_revision_id IN (`+placeholders(len(chunk))+`)
				`, stringsToAny(chunk)...)
				if err != nil {
					return err
				}
				delCoreIDs = append(delCoreIDs, ids...)
				delCoreRevIDs = append(delCoreRevIDs, mRevs...)
				delCoreSCRefs = append(delCoreSCRefs, scs...)
				return nil
			}); err != nil {
				return nil, err
			}
			if err := deleteByIn(conn, "core_memberships", "atom_revision_id", revs); err != nil {
				return nil, err
			}
		}
	case "procedure":
		if err := execSQL(conn, `DELETE FROM procedures WHERE procedure_id = ?`, req.TargetID); err != nil {
			return nil, err
		}
		for _, tbl := range []string{
			"procedure_state_events",
			"procedure_usages",
			"procedure_negative_evidence",
		} {
			if err := deleteByIn(conn, tbl, "procedure_revision_id", revs); err != nil {
				return nil, err
			}
		}
	case "core_membership":
		scs, err := queryStringColumn(conn, `
			SELECT support_contract_ref FROM core_memberships WHERE core_membership_id = ?
		`, req.TargetID)
		if err != nil {
			return nil, err
		}
		delCoreSCRefs = append(delCoreSCRefs, scs...)
		if err := execSQL(conn, `DELETE FROM core_memberships WHERE core_membership_id = ?`, req.TargetID); err != nil {
			return nil, err
		}
	}
	delCoreIDs = uniqueStrings(delCoreIDs)
	delCoreRevIDs = uniqueStrings(delCoreRevIDs)
	delCoreSCRefs = uniqueStrings(delCoreSCRefs)

	propConds := []string{`(target_kind = ? AND target_id = ?)`}
	propArgs := []any{req.TargetKind, req.TargetID}
	if len(revs) > 0 {
		propConds = append(propConds, `base_revision_id IN (`+placeholders(len(revs))+`)`)
		propArgs = append(propArgs, stringsToAny(revs)...)
	}
	if len(delCoreIDs) > 0 {
		ph := placeholders(len(delCoreIDs))
		propConds = append(propConds, `(target_kind = 'core_membership' AND target_id IN (`+ph+`))`)
		propArgs = append(propArgs, stringsToAny(delCoreIDs)...)
	}
	if len(delCoreRevIDs) > 0 {
		propConds = append(propConds, `base_revision_id IN (`+placeholders(len(delCoreRevIDs))+`)`)
		propArgs = append(propArgs, stringsToAny(delCoreRevIDs)...)
	}
	propWhere := strings.Join(propConds, ` OR `)
	delPropIDs, delPropRevIDs, err := queryStringPairs(
		conn, `SELECT proposal_id, proposal_revision_id FROM proposals WHERE `+propWhere, propArgs...,
	)
	if err != nil {
		return nil, err
	}
	delPropIDs = uniqueStrings(delPropIDs)
	delPropRevIDs = uniqueStrings(delPropRevIDs)
	if err := execSQL(conn, `DELETE FROM proposals WHERE `+propWhere, propArgs...); err != nil {
		return nil, err
	}
	fullyDeletedForgetPropIDs, err := filterAbsentIDs(conn, "proposals", "proposal_id", delPropIDs)
	if err != nil {
		return nil, err
	}
	if err := deleteByIn(conn, "proposal_audits", "proposal_id", fullyDeletedForgetPropIDs); err != nil {
		return nil, err
	}

	ownedSuccessors := uniqueStrings(concatSlices(allTargetIDs, delCoreIDs, delCoreRevIDs))
	var delOwnedContractIDs []string
	if err := forEachChunk(ownedSuccessors, 256, func(chunk []string) error {
		rows, err := queryStringColumn(conn, `
			SELECT support_contract_revision_id FROM support_contracts
			WHERE successor_ref IN (`+placeholders(len(chunk))+`)
		`, stringsToAny(chunk)...)
		if err != nil {
			return err
		}
		delOwnedContractIDs = append(delOwnedContractIDs, rows...)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := forEachChunk(delCoreSCRefs, 256, func(chunk []string) error {
		rows, err := queryStringColumn(conn, `
			SELECT support_contract_revision_id FROM support_contracts
			WHERE support_contract_revision_id IN (`+placeholders(len(chunk))+`)
		`, stringsToAny(chunk)...)
		if err != nil {
			return err
		}
		delOwnedContractIDs = append(delOwnedContractIDs, rows...)
		return nil
	}); err != nil {
		return nil, err
	}
	delOwnedContractIDs = uniqueStrings(delOwnedContractIDs)
	if err := deleteByIn(conn, "support_contracts", "support_contract_revision_id", delOwnedContractIDs); err != nil {
		return nil, err
	}

	if len(allTargetIDs) > 0 {
		if err := deleteByIn(conn, "recall_triggers", "source_revision_id", allTargetIDs); err != nil {
			return nil, err
		}
		var needConds []string
		var needArgs []any
		for _, id := range allTargetIDs {
			needConds = append(needConds, `revision_id = ? OR instr(payload_json, ?) > 0`)
			needArgs = append(needArgs, id, id)
		}
		needWhere := strings.Join(needConds, ` OR `)
		delNeedIDs, err := queryStringColumn(conn, `SELECT recall_need_id FROM recall_needs WHERE `+needWhere, needArgs...)
		if err != nil {
			return nil, err
		}
		delNeedIDs = uniqueStrings(delNeedIDs)
		for _, tbl := range []string{"recall_ledger_events", "recall_needs"} {
			if err := deleteByIn(conn, tbl, "recall_need_id", delNeedIDs); err != nil {
				return nil, err
			}
		}
	}

	if req.TargetKind == "atom" || req.TargetKind == "procedure" {
		if err := execSQL(conn, `
			DELETE FROM memory_vitality WHERE object_kind = ? AND object_id = ?
		`, req.TargetKind, req.TargetID); err != nil {
			return nil, err
		}
	}
	if err := execSQL(conn, `
		DELETE FROM deep_dream_negative_pairs WHERE left_id = ? OR right_id = ?
	`, req.TargetID, req.TargetID); err != nil {
		return nil, err
	}

	allDeletedForgetIDs := uniqueStrings(concatSlices(
		allTargetIDs,
		delCoreIDs,
		delCoreRevIDs,
		fullyDeletedForgetPropIDs,
		delPropRevIDs,
		delOwnedContractIDs,
	))

	if err := forEachChunk(allDeletedForgetIDs, 256, func(chunk []string) error {
		ph := placeholders(len(chunk))
		rArgs := append(stringsToAny(chunk), stringsToAny(chunk)...)
		return execSQL(conn, `DELETE FROM relations WHERE source_id IN (`+ph+`) OR target_id IN (`+ph+`)`, rArgs...)
	}); err != nil {
		return nil, err
	}

	deletedDocs := 0
	if err := forEachChunk(allDeletedForgetIDs, 100, func(chunk []string) error {
		ph := placeholders(len(chunk))
		cArgs := stringsToAny(chunk)
		sdArgs := make([]any, 0, len(cArgs)*3)
		sdArgs = append(sdArgs, cArgs...)
		sdArgs = append(sdArgs, cArgs...)
		sdArgs = append(sdArgs, cArgs...)
		n, err := deleteSearchDocsConnWhere(conn,
			`source_ref IN (`+ph+`) OR doc_id IN (`+ph+`) OR candidate_id IN (`+ph+`)`,
			sdArgs,
		)
		deletedDocs += n
		return err
	}); err != nil {
		return nil, err
	}

	revsJSONBytes, err := json.Marshal(revs)
	if err != nil {
		return nil, err
	}
	auditRef := purgeJobID
	if err := execSQL(conn, `
		INSERT INTO object_deletions (
			target_kind, target_id, phase, deletion_generation, purge_job_id, purge_job_audit_ref,
			semantic_kind_hash, canonical_payload_hash, scope_identity_hash, source_derivation_guard_hash,
			exact_revision_ids_json, recorded_at_us, updated_seq, payload_json
		) VALUES (?, ?, 'purged', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(target_kind, target_id) DO UPDATE SET
			phase                        = 'purged',
			deletion_generation          = excluded.deletion_generation,
			purge_job_id                 = excluded.purge_job_id,
			purge_job_audit_ref          = excluded.purge_job_audit_ref,
			semantic_kind_hash           = excluded.semantic_kind_hash,
			canonical_payload_hash       = excluded.canonical_payload_hash,
			scope_identity_hash          = excluded.scope_identity_hash,
			source_derivation_guard_hash = excluded.source_derivation_guard_hash,
			exact_revision_ids_json      = excluded.exact_revision_ids_json,
			recorded_at_us               = excluded.recorded_at_us,
			updated_seq                  = excluded.updated_seq,
			payload_json                 = excluded.payload_json
	`, req.TargetKind, req.TargetID, deletionGen, purgeJobID, &auditRef,
		req.Guards.SemanticKindHash, req.Guards.CanonicalPayloadHash,
		req.Guards.ScopeIdentityHash, req.Guards.SourceDerivationGuardHash,
		string(revsJSONBytes), recordedAtUS, seq, payloadJSON); err != nil {
		return nil, err
	}

	return &ForgetObjectResult{
		DeletionGeneration:  deletionGen,
		PurgeJobID:          purgeJobID,
		ExactRevisionIDs:    revs,
		SuppressedRefHashes: suppressedHashes,
		SharedSourceCount:   sharedCount,
		CascadedContracts:   cascadedContracts,
		CascadedProcedures:  cascadedProcs,
		DeletedSearchDocs:   deletedDocs,
	}, nil
}

func isSuppressionHashSharedWithSurvivor(conn *sqlite3.Conn, refHash, targetID string, allTargetIDs []string) (bool, error) {
	ph := placeholders(len(allTargetIDs))
	args := append([]any{refHash, targetID}, stringsToAny(allTargetIDs)...)
	n, err := querySingleInt64(conn, `
		SELECT COUNT(*) FROM search_docs
		WHERE row_variant = 'object'
		  AND suppression_ref_hash = ?
		  AND (source_ref IS NULL OR source_ref <> ?)
		  AND doc_id NOT IN (`+ph+`)
	`, args...)
	if err != nil {
		return false, err
	}
	if n > 0 {
		return true, nil
	}
	args2 := append([]any{refHash, targetID}, stringsToAny(allTargetIDs)...)
	n2, err := querySingleInt64(conn, `
		SELECT COUNT(*) FROM relations rel
		JOIN source_records sr ON sr.source_observation_id = rel.target_id
		JOIN atoms a ON a.revision_id = rel.source_id
		WHERE rel.relation_kind = 'atom_from_source_observation'
		  AND sr.suppression_ref_hash = ?
		  AND a.atom_id <> ?
		  AND rel.source_id NOT IN (`+ph+`)
	`, args2...)
	if err != nil {
		return false, err
	}
	return n2 > 0, nil
}

func applyForgetDownstreamCascades(
	conn *sqlite3.Conn,
	seq int64,
	recordedAtUS int64,
	targetID string,
	allTargetIDs []string,
) (cascadedContracts []string, cascadedProcs []string, err error) {
	if len(allTargetIDs) == 0 {
		return nil, nil, nil
	}
	ph := placeholders(len(allTargetIDs))
	contractSet := make(map[string]string)

	stmt, _, err := conn.Prepare(`
		SELECT sc.support_contract_revision_id, sc.successor_ref
		FROM support_contracts sc
		JOIN relations rel ON (rel.source_id = sc.support_contract_revision_id OR rel.target_id = sc.support_contract_revision_id)
		WHERE (rel.target_id IN (` + ph + `) OR rel.source_id IN (` + ph + `))
		  AND sc.successor_ref NOT IN (` + ph + `)
	`)
	if err != nil {
		return nil, nil, err
	}
	rArgs := append(append(stringsToAny(allTargetIDs), stringsToAny(allTargetIDs)...), stringsToAny(allTargetIDs)...)
	if err := bindAnyArgs(stmt, rArgs); err != nil {
		stmt.Close()
		return nil, nil, err
	}
	for stmt.Step() {
		contractSet[stmt.ColumnText(0)] = stmt.ColumnText(1)
	}
	if err := stmt.Err(); err != nil {
		stmt.Close()
		return nil, nil, err
	}
	stmt.Close()

	var jsonConds []string
	var jsonArgs []any
	for _, id := range allTargetIDs {
		jsonConds = append(jsonConds, `instr(contract_json, ?) > 0`)
		jsonArgs = append(jsonArgs, id)
	}
	jsonArgs = append(jsonArgs, stringsToAny(allTargetIDs)...)
	stmt2, _, err := conn.Prepare(`
		SELECT support_contract_revision_id, successor_ref
		FROM support_contracts
		WHERE (` + strings.Join(jsonConds, ` OR `) + `)
		  AND successor_ref NOT IN (` + ph + `)
	`)
	if err != nil {
		return nil, nil, err
	}
	if err := bindAnyArgs(stmt2, jsonArgs); err != nil {
		stmt2.Close()
		return nil, nil, err
	}
	for stmt2.Step() {
		contractSet[stmt2.ColumnText(0)] = stmt2.ColumnText(1)
	}
	if err := stmt2.Err(); err != nil {
		stmt2.Close()
		return nil, nil, err
	}
	stmt2.Close()

	depSuccessors := make(map[string]struct{})
	for _, contractID := range sortedKeysMap(contractSet) {
		succ := contractSet[contractID]
		if err := execSQL(conn, `
			UPDATE support_contracts
			SET validation_state = 'revalidation_pending',
			    dependency_generation = dependency_generation + 1,
			    updated_seq = ?
			WHERE support_contract_revision_id = ?
		`, seq, contractID); err != nil {
			return nil, nil, err
		}
		cascadedContracts = append(cascadedContracts, contractID)
		depSuccessors[succ] = struct{}{}
	}

	if len(depSuccessors) > 0 {
		succList := sortedKeys(depSuccessors)
		sph := placeholders(len(succList))
		pArgs := append(stringsToAny(succList), stringsToAny(succList)...)
		pStmt, _, err := conn.Prepare(`
			SELECT revision_id, procedure_id, publication_state
			FROM procedures
			WHERE scope_kind = 'global'
			  AND is_current = 1
			  AND publication_state IN ('active_probationary', 'active_stable')
			  AND (revision_id IN (` + sph + `) OR procedure_id IN (` + sph + `))
			ORDER BY revision_id ASC
		`)
		if err != nil {
			return nil, nil, err
		}
		if err := bindAnyArgs(pStmt, pArgs); err != nil {
			pStmt.Close()
			return nil, nil, err
		}
		type procRow struct {
			revID, procID, prevState string
		}
		var toHold []procRow
		for pStmt.Step() {
			toHold = append(toHold, procRow{
				revID:     pStmt.ColumnText(0),
				procID:    pStmt.ColumnText(1),
				prevState: pStmt.ColumnText(2),
			})
		}
		if err := pStmt.Err(); err != nil {
			pStmt.Close()
			return nil, nil, err
		}
		pStmt.Close()

		for _, pr := range toHold {
			if err := execSQL(conn, `
				UPDATE procedures
				SET publication_state = 'review_hold',
				    support_state = 'revalidation_pending',
				    updated_seq = ?
				WHERE revision_id = ?
			`, seq, pr.revID); err != nil {
				return nil, nil, err
			}
			if err := execSQL(conn, `
				UPDATE procedure_state_events SET is_current = 0
				WHERE procedure_revision_id = ? AND is_current = 1
			`, pr.revID); err != nil {
				return nil, nil, err
			}
			evUUID, err := uuid.NewV7()
			if err != nil {
				return nil, nil, err
			}
			evID := "pstate:" + evUUID.String()
			fromS := pr.prevState
			resumeS := pr.prevState
			if err := execSQL(conn, `
				INSERT INTO procedure_state_events (
					state_event_id, procedure_revision_id, from_state, to_state,
					reason, resume_state, is_current, created_at_us, updated_seq, payload_json
				) VALUES (?, ?, ?, 'review_hold', 'support_pending', ?, 1, ?, ?, ?)
			`, evID, pr.revID, &fromS, &resumeS, recordedAtUS, seq,
				fmt.Sprintf(`{"reason":"support_pending","forgotten_target_id":%q}`, targetID)); err != nil {
				return nil, nil, err
			}
			cascadedProcs = append(cascadedProcs, pr.procID)
		}
	}
	return cascadedContracts, cascadedProcs, nil
}
