package store

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"evertrace/internal/model"
	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

// ForgetObjectRequest defines a hard irreversible object deletion request.
type ForgetObjectRequest struct {
	TargetKind                    string // "atom" | "procedure" | "core_membership"
	TargetID                      string
	PurgeJobID                    string // optional; defaults to UUIDv7
	Guards                        model.ObjectDeletionGuards
	ExactRevisionIDs              []string // optional additional revision IDs
	CandidateSuppressionRefHashes []string // optional explicit source suppression hashes
	RecordedAtUS                  int64
	PayloadJSON                   string
}

// ForgetObjectResult summarizes the completed hard deletion and downstream cascades.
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

// ForgetObject performs a single-transaction irreversible hard deletion of an
// atom, procedure, or core_membership, writing permanent tombstones to
// object_deletions, recording suppression_hashes ONLY for unshared sources,
// cascading Global support_contracts -> revalidation_pending and Global
// procedures -> review_hold, and removing search_docs/search_fts (automatically
// cascading search_vectors via ON DELETE CASCADE).
func (s *Store) ForgetObject(ctx context.Context, req ForgetObjectRequest) (*ForgetObjectResult, error) {
	var res *ForgetObjectResult
	err := s.WithWriteTx(ctx, func(tx *Tx) error {
		var txErr error
		res, txErr = tx.ForgetObject(req)
		return txErr
	})
	return res, err
}

// ForgetObject executes hard object forget inside an active write transaction.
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
	stmt, _, err := conn.Prepare(`
		UPDATE store_meta
		SET object_deletion_generation = object_deletion_generation + 1
		WHERE id = 1
		RETURNING object_deletion_generation
	`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, err
		}
		return 0, ErrStoreCorrupt
	}
	return stmt.ColumnInt64(0), nil
}

func bumpScopePurgeGeneration(conn *sqlite3.Conn) (int64, error) {
	stmt, _, err := conn.Prepare(`
		UPDATE store_meta
		SET scope_purge_generation = scope_purge_generation + 1
		WHERE id = 1
		RETURNING scope_purge_generation
	`)
	if err != nil {
		return 0, err
	}
	defer stmt.Close()
	if !stmt.Step() {
		if err := stmt.Err(); err != nil {
			return 0, err
		}
		return 0, ErrStoreCorrupt
	}
	return stmt.ColumnInt64(0), nil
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
	// 1. Collect all revision IDs for the target.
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

	// Collect all identifiers matching this object (target_id + all its revisions).
	allTargetIDs := make([]string, 0, len(revs)+1)
	allTargetIDs = append(allTargetIDs, req.TargetID)
	allTargetIDs = append(allTargetIDs, revs...)

	// 2. Discover candidate source suppression ref hashes and partition into
	//    unshared (suppress) vs shared (keep visible for surviving memories!).
	candHashSet := make(map[string]struct{})
	for _, h := range req.CandidateSuppressionRefHashes {
		if h != "" {
			candHashSet[h] = struct{}{}
		}
	}
	// From search_docs belonging to target.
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
	// From atom_from_source_observation relations -> source_records.suppression_ref_hash.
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

	// 3. Downstream Global support_contracts -> revalidation_pending &
	//    active Global procedures -> review_hold (BEFORE deleting relations!).
	cascadedContracts, cascadedProcs, err := applyForgetDownstreamCascades(conn, seq, recordedAtUS, req.TargetID, allTargetIDs)
	if err != nil {
		return nil, err
	}

	// 4. Delete entity revisions and all dependent rows in one atomic transaction.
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

	// Delete proposals targeting this object (or cascaded core_memberships) + their audits.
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

	// Collect & delete owned support_contracts whose successor_ref IS this target,
	// its revisions, or any cascaded core_membership.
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

	// Delete recall_triggers and recall_needs referencing target revisions.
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

	// Delete vitality & negative pairs for target.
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

	// Delete relations touching target, its revisions, or cascaded core_memberships/proposals/contracts.
	if err := forEachChunk(allDeletedForgetIDs, 256, func(chunk []string) error {
		ph := placeholders(len(chunk))
		rArgs := append(stringsToAny(chunk), stringsToAny(chunk)...)
		return execSQL(conn, `DELETE FROM relations WHERE source_id IN (`+ph+`) OR target_id IN (`+ph+`)`, rArgs...)
	}); err != nil {
		return nil, err
	}

	// Delete search_fts & search_docs for target AND all cascaded core_memberships/proposals/contracts
	// -> ON DELETE CASCADE automatically erases search_vectors!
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

	// 5. Record permanent object_deletions tombstone.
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
	// Check surviving object search_docs referencing the same suppression_ref_hash.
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
	// Check surviving atoms linked via atom_from_source_observation -> source_records with this ref_hash.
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
	// Find surviving support_contracts depending on targetID/revs whose successor_ref is NOT this target.
	contractSet := make(map[string]string) // contract_rev_id -> successor_ref

	// Via relations (support_contract_supports_revision).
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

	// Via contract_json literal reference (instr).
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

	// Update every dependent surviving support_contract to revalidation_pending.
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

	// Put dependent active Global procedures into review_hold (with resume_state recorded).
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

// ============================================================================
// Repository Scope Purge
// ============================================================================

type PurgeRepositoryRequest struct {
	RepositoryID       string
	RepositoryRevision int64
	PurgeJobID         string // optional; defaults to UUIDv7
	RecordedAtUS       int64
	PayloadJSON        string
}

type PurgeRepositoryResult struct {
	RepositoryID       string
	DeletionGeneration int64
	PurgeJobID         string
	Stage              string // "purged"
	DeletedSearchDocs  int
	RevokedJobs        int
}

// PurgeRepository executes the repository scope purge state machine
// (`pending -> projection_closed -> physical_deleting -> purged`) atomically,
// deleting the full repository closure across all tables, search_docs/search_fts
// (cascading search_vectors), revoking active repository jobs, and recording
// the permanent scope_purges tombstone.
func (s *Store) PurgeRepository(ctx context.Context, req PurgeRepositoryRequest) (*PurgeRepositoryResult, error) {
	var res *PurgeRepositoryResult
	err := s.WithWriteTx(ctx, func(tx *Tx) error {
		var txErr error
		res, txErr = tx.PurgeRepository(req)
		return txErr
	})
	return res, err
}

// PurgeRepository executes repository purge inside an active write transaction.
func (tx *Tx) PurgeRepository(req PurgeRepositoryRequest) (*PurgeRepositoryResult, error) {
	if req.RepositoryID == "" {
		return nil, fmt.Errorf("%w: empty repository_id", ErrInvalidInput)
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
	repoRev := req.RepositoryRevision
	if repoRev <= 0 {
		if r, err := tx.GetRepository(req.RepositoryID); err == nil {
			repoRev = r.RepositoryRevision
		} else {
			repoRev = 1
		}
	}

	gen, err := bumpScopePurgeGeneration(tx.conn)
	if err != nil {
		return nil, err
	}

	res, err := applyRepositoryPurgeInConn(tx.conn, tx.seq, gen, repoRev, purgeJobID, recordedAt, payloadJSON, req.RepositoryID)
	if err != nil {
		return nil, err
	}
	tx.MarkVectorsDirty()
	return res, nil
}

func applyRepositoryPurgeInConn(
	conn *sqlite3.Conn,
	seq int64,
	deletionGen int64,
	repoRev int64,
	purgeJobID string,
	recordedAtUS int64,
	payloadJSON string,
	repoID string,
) (*PurgeRepositoryResult, error) {
	// Stage 1: pending
	if err := execSQL(conn, `
		INSERT INTO scope_purges (
			repository_id, repository_revision, stage, confirmation_frontier,
			deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
			recorded_at_us, updated_seq, payload_json
		) VALUES (?, ?, 'pending', ?, ?, 0, ?, NULL, ?, ?, ?)
		ON CONFLICT(repository_id) DO UPDATE SET
			repository_revision   = excluded.repository_revision,
			stage                 = 'pending',
			confirmation_frontier = excluded.confirmation_frontier,
			deletion_generation   = excluded.deletion_generation,
			next_ordinal          = 0,
			purge_job_id          = excluded.purge_job_id,
			terminal_audit_ref    = NULL,
			recorded_at_us        = excluded.recorded_at_us,
			updated_seq           = excluded.updated_seq,
			payload_json          = excluded.payload_json
	`, repoID, repoRev, seq, deletionGen, purgeJobID, recordedAtUS, seq, payloadJSON); err != nil {
		return nil, err
	}

	// Stage 2: projection_closed
	if err := execSQL(conn, `UPDATE scope_purges SET stage = 'projection_closed', updated_seq = ? WHERE repository_id = ?`, seq, repoID); err != nil {
		return nil, err
	}

	// Gather full transitive closure IDs for this repository BEFORE physical deletes.
	worktreeIDs, err := queryStringColumn(conn, `SELECT DISTINCT worktree_id FROM worktrees WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	worktreeIDs = uniqueStrings(worktreeIDs)
	worktreeSet := toStringSet(worktreeIDs)

	capInvJobIDs, err := queryStringColumn(conn, `SELECT DISTINCT job_id FROM capability_inventories WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	capInvJobIDs = uniqueStrings(capInvJobIDs)

	// Sessions belonging to R1 (by resolved/prospective repo or R1 worktree).
	sessionKeys, sessionIDs, purgedSessionSourceInstanceIDs, err := queryStringTriples(conn, `
		SELECT source_key, session_id, source_instance_id
		FROM sessions
		WHERE resolved_repository_id = ? OR prospective_repository_id = ?
	`, repoID, repoID)
	if err != nil {
		return nil, err
	}
	if err := forEachChunk(worktreeIDs, 128, func(chunk []string) error {
		ph := placeholders(len(chunk))
		args := append([]any{repoID}, append(stringsToAny(chunk), stringsToAny(chunk)...)...)
		ks, sids, insts, err := queryStringTriples(conn, `
			SELECT source_key, session_id, source_instance_id
			FROM sessions
			WHERE (resolved_repository_id IS NULL OR resolved_repository_id = ?)
			  AND (resolved_worktree_id IN (`+ph+`) OR prospective_worktree_id IN (`+ph+`))
		`, args...)
		if err != nil {
			return err
		}
		sessionKeys = append(sessionKeys, ks...)
		sessionIDs = append(sessionIDs, sids...)
		purgedSessionSourceInstanceIDs = append(purgedSessionSourceInstanceIDs, insts...)
		return nil
	}); err != nil {
		return nil, err
	}
	sessionKeys = uniqueStrings(sessionKeys)
	sessionIDs = uniqueStrings(sessionIDs)
	purgedSessionSourceInstanceIDs = uniqueStrings(purgedSessionSourceInstanceIDs)

	// Workstreams belonging to R1 (by repository_id or worktree_id).
	workstreamIDs, err := queryStringColumn(conn, `SELECT DISTINCT workstream_id FROM workstreams WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	if err := appendScopedColumnBy(conn, repoID, "workstreams", "workstream_id", "worktree_id", worktreeIDs, &workstreamIDs); err != nil {
		return nil, err
	}
	workstreamIDs = uniqueStrings(workstreamIDs)

	var workstreamRevIDs, candidateTaskIDs []string
	if err := appendPairsBy(
		conn, "workstreams", "revision_id", "task_id", "workstream_id",
		workstreamIDs, &workstreamRevIDs, &candidateTaskIDs,
	); err != nil {
		return nil, err
	}
	workstreamRevIDs = uniqueStrings(workstreamRevIDs)

	// Work episodes belonging to R1 (by repository_id, worktree_id, or workstream_id — even when repository_id IS NULL!).
	episodeIDs, err := queryStringColumn(conn, `SELECT DISTINCT episode_id FROM work_episodes WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	if err := appendScopedColumnBy(conn, repoID, "work_episodes", "episode_id", "worktree_id", worktreeIDs, &episodeIDs); err != nil {
		return nil, err
	}
	if err := appendScopedColumnBy(conn, repoID, "work_episodes", "episode_id", "workstream_id", workstreamIDs, &episodeIDs); err != nil {
		return nil, err
	}
	episodeIDs = uniqueStrings(episodeIDs)

	var episodeRevIDs []string
	if err := appendPairsBy(conn, "work_episodes", "revision_id", "task_id", "episode_id", episodeIDs, &episodeRevIDs, &candidateTaskIDs); err != nil {
		return nil, err
	}
	episodeRevIDs = uniqueStrings(episodeRevIDs)

	// Work attempts belonging to R1 (by repository_id, worktree_id, workstream_id, or episode_id).
	attemptIDs, err := queryStringColumn(conn, `SELECT DISTINCT attempt_id FROM work_attempts WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	if err := appendScopedColumnBy(conn, repoID, "work_attempts", "attempt_id", "worktree_id", worktreeIDs, &attemptIDs); err != nil {
		return nil, err
	}
	if err := appendScopedColumnBy(conn, repoID, "work_attempts", "attempt_id", "workstream_id", workstreamIDs, &attemptIDs); err != nil {
		return nil, err
	}
	if err := appendScopedColumnBy(conn, repoID, "work_attempts", "attempt_id", "episode_id", episodeIDs, &attemptIDs); err != nil {
		return nil, err
	}
	attemptIDs = uniqueStrings(attemptIDs)

	var attemptRevIDs, resultEvIDs, resultEvRevIDs []string
	if err := appendPairsBy(conn, "work_attempts", "revision_id", "task_id", "attempt_id", attemptIDs, &attemptRevIDs, &candidateTaskIDs); err != nil {
		return nil, err
	}
	attemptRevIDs = uniqueStrings(attemptRevIDs)
	if err := appendPairsBy(
		conn, "result_evidence", "result_evidence_id", "revision_id", "attempt_id",
		attemptIDs, &resultEvIDs, &resultEvRevIDs,
	); err != nil {
		return nil, err
	}

	// Work artifacts (Phase A: by repository_id or worktree_id).
	artifactIDs, artifactRevIDs, artTaskIDs, err := queryStringTriples(conn, `
		SELECT work_artifact_id, revision_id, task_id FROM work_artifacts WHERE repository_id = ?
	`, repoID)
	if err != nil {
		return nil, err
	}
	candidateTaskIDs = append(candidateTaskIDs, artTaskIDs...)
	if err := forEachChunk(worktreeIDs, 256, func(chunk []string) error {
		args := append([]any{repoID}, stringsToAny(chunk)...)
		ids, revs, tids, err := queryStringTriples(conn, `
			SELECT work_artifact_id, revision_id, task_id FROM work_artifacts
			WHERE (repository_id IS NULL OR repository_id = ?) AND worktree_id IN (`+placeholders(len(chunk))+`)
		`, args...)
		if err != nil {
			return err
		}
		artifactIDs = append(artifactIDs, ids...)
		artifactRevIDs = append(artifactRevIDs, revs...)
		candidateTaskIDs = append(candidateTaskIDs, tids...)
		return nil
	}); err != nil {
		return nil, err
	}

	// Additional candidate tasks referenced directly by R1-scoped atoms/proposals/digests/sources.
	directTaskIDs, err := queryStringColumn(conn, `
		SELECT DISTINCT task_id FROM atoms WHERE repository_id = ? AND task_id IS NOT NULL
		UNION SELECT DISTINCT task_id FROM proposals WHERE repository_id = ? AND task_id IS NOT NULL
		UNION SELECT DISTINCT task_id FROM source_records WHERE repository_id = ? AND task_id IS NOT NULL
		UNION SELECT DISTINCT task_id FROM semantic_digests WHERE repository_id = ? AND task_id IS NOT NULL
	`, repoID, repoID, repoID, repoID)
	if err != nil {
		return nil, err
	}
	candidateTaskIDs = append(candidateTaskIDs, directTaskIDs...)
	for _, f := range []struct {
		table, col string
		ids        []string
	}{
		{"atoms", "worktree_id", worktreeIDs},
		{"proposals", "worktree_id", worktreeIDs},
		{"semantic_digests", "worktree_id", worktreeIDs},
		{"semantic_digests", "episode_id", episodeIDs},
		{"semantic_digests", "source_instance_id", purgedSessionSourceInstanceIDs},
	} {
		if err := appendScopedColumnBy(conn, repoID, f.table, "task_id", f.col, f.ids, &candidateTaskIDs); err != nil {
			return nil, err
		}
	}

	// Collect Phase-A work_bindings (and their primary_task_id) BEFORE deleting work_bindings!
	var wbRecordIDs, wbObjectIDs, wbRevIDs []string
	if err := collectWorkBindings(conn, `repository_id = ?`, []any{repoID},
		&wbRecordIDs, &wbObjectIDs, &wbRevIDs, &candidateTaskIDs); err != nil {
		return nil, err
	}
	for _, f := range []struct {
		col string
		ids []string
	}{
		{"worktree_id", worktreeIDs},
		{"primary_workstream_id", workstreamIDs},
		{"episode_id", episodeIDs},
	} {
		if err := collectScopedWorkBindingsBy(conn, repoID, f.col, f.ids,
			&wbRecordIDs, &wbObjectIDs, &wbRevIDs, &candidateTaskIDs); err != nil {
			return nil, err
		}
	}
	wbRecordIDs = uniqueStrings(wbRecordIDs)

	// Scan tasks.payload_json.scope_memberships for repoID or R1 worktreeIDs.
	scopeTaskIDs, err := collectTaskIDsByScopeMemberships(conn, repoID, worktreeSet)
	if err != nil {
		return nil, err
	}
	candidateTaskIDs = append(candidateTaskIDs, scopeTaskIDs...)

	// Stage 3: physical_deleting
	if err := execSQL(conn, `
		UPDATE scope_purges
		SET stage = 'physical_deleting', next_ordinal = 1, updated_seq = ?
		WHERE repository_id = ?
	`, seq, repoID); err != nil {
		return nil, err
	}

	// Delete repository & worktree tables.
	for _, q := range []string{
		`DELETE FROM repositories WHERE repository_id = ?`,
		`DELETE FROM worktrees WHERE repository_id = ?`,
		`DELETE FROM worktree_snapshots WHERE repository_id = ?`,
		`DELETE FROM capability_inventories WHERE repository_id = ?`,
	} {
		if err := execSQL(conn, q, repoID); err != nil {
			return nil, err
		}
	}
	if err := deleteByIn(conn, "worktree_snapshots", "worktree_id", worktreeIDs); err != nil {
		return nil, err
	}
	if err := forEachChunk(worktreeIDs, 128, func(chunk []string) error {
		ph := placeholders(len(chunk))
		wArgs := append(stringsToAny(chunk), stringsToAny(chunk)...)
		return execSQL(conn, `DELETE FROM worktree_transitions WHERE from_worktree_id IN (`+ph+`) OR to_worktree_id IN (`+ph+`)`, wArgs...)
	}); err != nil {
		return nil, err
	}

	// Delete sessions belonging to R1.
	if err := deleteByIn(conn, "sessions", "source_key", sessionKeys); err != nil {
		return nil, err
	}
	purgedOnlySessionIDs, err := filterAbsentIDs(conn, "sessions", "session_id", sessionIDs)
	if err != nil {
		return nil, err
	}

	// Collect Phase-A source_records (by repository_id, worktree_id, purged session source_instance_id, or purged-only session_ref).
	var sourceObsIDs, sourceReceiptIDs, srcRecInstanceIDs []string
	collectSourceRecords := func(whereSQL string, args ...any) error {
		stmt, _, err := conn.Prepare(`
			SELECT source_observation_id, source_receipt_id, source_instance_id, task_id
			FROM source_records
			WHERE ` + whereSQL)
		if err != nil {
			return err
		}
		defer stmt.Close()
		if err := bindAnyArgs(stmt, args); err != nil {
			return err
		}
		for stmt.Step() {
			sourceObsIDs = append(sourceObsIDs, stmt.ColumnText(0))
			sourceReceiptIDs = append(sourceReceiptIDs, stmt.ColumnText(1))
			srcRecInstanceIDs = append(srcRecInstanceIDs, stmt.ColumnText(2))
			if stmt.ColumnType(3) != sqlite3.NULL {
				candidateTaskIDs = append(candidateTaskIDs, stmt.ColumnText(3))
			}
		}
		return stmt.Err()
	}
	collectScopedSources := func(col string, ids []string) error {
		return forEachChunk(ids, 256, func(chunk []string) error {
			args := append([]any{repoID}, stringsToAny(chunk)...)
			return collectSourceRecords(`(repository_id IS NULL OR repository_id = ?) AND `+col+` IN (`+placeholders(len(chunk))+`)`, args...)
		})
	}
	if err := collectSourceRecords(`repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := collectScopedSources("worktree_id", worktreeIDs); err != nil {
		return nil, err
	}
	if err := collectScopedSources("source_instance_id", purgedSessionSourceInstanceIDs); err != nil {
		return nil, err
	}
	if err := collectScopedSources("source_session_ref", purgedOnlySessionIDs); err != nil {
		return nil, err
	}

	// Delete work layer tables BEFORE checking R1-exclusive tasks (so remWS == 0 && remEP == 0 sees purged workstream episodes!).
	if err := deleteByIn(conn, "workstreams", "workstream_id", workstreamIDs); err != nil {
		return nil, err
	}
	for _, tbl := range []string{"work_episodes", "episode_sessions", "derivation_runs"} {
		if err := deleteByIn(conn, tbl, "episode_id", episodeIDs); err != nil {
			return nil, err
		}
	}
	for _, tbl := range []string{"work_checkpoints", "derivation_runs"} {
		if err := deleteByIn(conn, tbl, "episode_revision_id", episodeRevIDs); err != nil {
			return nil, err
		}
	}
	for _, tbl := range []string{"work_attempts", "result_evidence"} {
		if err := deleteByIn(conn, tbl, "attempt_id", attemptIDs); err != nil {
			return nil, err
		}
	}
	if err := deleteByIn(conn, "work_artifacts", "revision_id", uniqueStrings(artifactRevIDs)); err != nil {
		return nil, err
	}
	if err := deleteByIn(conn, "work_bindings", "record_id", wbRecordIDs); err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM recovery_bundles WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := deleteByIn(conn, "recovery_bundles", "worktree_id", worktreeIDs); err != nil {
		return nil, err
	}

	// Identify & delete R1-exclusive tasks across ALL surviving non-R1 references
	// (workstreams, work_episodes, work_attempts, work_bindings, and tasks.payload_json.scope_memberships).
	purgedRepoIDs, err := queryStringColumn(conn, `SELECT DISTINCT repository_id FROM scope_purges`)
	if err != nil {
		return nil, err
	}
	purgedRepoSet := toStringSet(purgedRepoIDs)
	purgedRepoSet[repoID] = struct{}{}

	survivingWTIDs, err := queryStringColumn(conn, `
		SELECT DISTINCT worktree_id FROM worktrees
		WHERE NOT EXISTS (SELECT 1 FROM scope_purges sp WHERE sp.repository_id = worktrees.repository_id)
	`)
	if err != nil {
		return nil, err
	}
	survivingWorktreeSet := toStringSet(survivingWTIDs)

	candidateTaskIDs = uniqueStrings(candidateTaskIDs)
	var deletedTaskIDs, deletedTaskRevIDs []string
	for _, tid := range candidateTaskIDs {
		hasWorkRef, err := taskHasSurvivingWorkRefs(conn, tid)
		if err != nil {
			return nil, err
		}
		if hasWorkRef {
			continue
		}
		hasScopeRef, err := taskHasSurvivingScopeMembership(
			conn, tid, purgedRepoSet, worktreeSet, survivingWorktreeSet,
		)
		if err != nil {
			return nil, err
		}
		if !hasScopeRef {
			deletedTaskIDs = append(deletedTaskIDs, tid)
		}
	}
	deletedTaskIDs = uniqueStrings(deletedTaskIDs)
	if len(deletedTaskIDs) > 0 {
		if err := forEachChunk(deletedTaskIDs, 256, func(chunk []string) error {
			revs, err := queryStringColumn(conn, `SELECT revision_id FROM tasks WHERE task_id IN (`+placeholders(len(chunk))+`)`, stringsToAny(chunk)...)
			if err != nil {
				return err
			}
			deletedTaskRevIDs = append(deletedTaskRevIDs, revs...)
			return nil
		}); err != nil {
			return nil, err
		}
		if err := deleteByIn(conn, "tasks", "task_id", deletedTaskIDs); err != nil {
			return nil, err
		}

		// Clean any remaining task-scoped episodes/checkpoints/derivation_runs for deleted tasks.
		var extraEpIDs, extraEpRevs []string
		if err := appendScopedPairsBy(
			conn, repoID, "work_episodes", "episode_id", "revision_id", "task_id",
			deletedTaskIDs, &extraEpIDs, &extraEpRevs,
		); err != nil {
			return nil, err
		}
		extraEpIDs = uniqueStrings(extraEpIDs)
		extraEpRevs = uniqueStrings(extraEpRevs)
		if len(extraEpIDs) > 0 {
			episodeIDs = append(episodeIDs, extraEpIDs...)
			episodeRevIDs = append(episodeRevIDs, extraEpRevs...)
			for _, tbl := range []string{"work_episodes", "episode_sessions", "derivation_runs"} {
				if err := deleteByIn(conn, tbl, "episode_id", extraEpIDs); err != nil {
					return nil, err
				}
			}
			for _, tbl := range []string{"work_checkpoints", "derivation_runs"} {
				if err := deleteByIn(conn, tbl, "episode_revision_id", extraEpRevs); err != nil {
					return nil, err
				}
			}
		}

		// Clean any remaining task-scoped attempts/result_evidence/artifacts/bindings/source_records for deleted tasks.
		var extraAttIDs, extraAttRevs []string
		if err := appendScopedPairsBy(
			conn, repoID, "work_attempts", "attempt_id", "revision_id", "task_id",
			deletedTaskIDs, &extraAttIDs, &extraAttRevs,
		); err != nil {
			return nil, err
		}
		if err := appendScopedPairsBy(
			conn, repoID, "work_attempts", "attempt_id", "revision_id", "episode_id",
			extraEpIDs, &extraAttIDs, &extraAttRevs,
		); err != nil {
			return nil, err
		}
		extraAttIDs = uniqueStrings(extraAttIDs)
		if len(extraAttIDs) > 0 {
			attemptIDs = append(attemptIDs, extraAttIDs...)
			attemptRevIDs = append(attemptRevIDs, extraAttRevs...)
			if err := appendPairsBy(
				conn, "result_evidence", "result_evidence_id", "revision_id", "attempt_id",
				extraAttIDs, &resultEvIDs, &resultEvRevIDs,
			); err != nil {
				return nil, err
			}
			for _, tbl := range []string{"result_evidence", "work_attempts"} {
				if err := deleteByIn(conn, tbl, "attempt_id", extraAttIDs); err != nil {
					return nil, err
				}
			}
		}

		var extraArtIDs, extraArtRevs []string
		if err := appendScopedPairsBy(
			conn, repoID, "work_artifacts", "work_artifact_id", "revision_id", "task_id",
			deletedTaskIDs, &extraArtIDs, &extraArtRevs,
		); err != nil {
			return nil, err
		}
		if len(extraArtRevs) > 0 {
			artifactIDs = append(artifactIDs, extraArtIDs...)
			artifactRevIDs = append(artifactRevIDs, extraArtRevs...)
			if err := deleteByIn(conn, "work_artifacts", "revision_id", uniqueStrings(extraArtRevs)); err != nil {
				return nil, err
			}
		}
		var extraWBRecs, extraWBObjs, extraWBRevs []string
		if err := collectScopedWorkBindingsBy(conn, repoID, "primary_task_id", deletedTaskIDs,
			&extraWBRecs, &extraWBObjs, &extraWBRevs, nil); err != nil {
			return nil, err
		}
		if err := collectScopedWorkBindingsBy(conn, repoID, "episode_id", extraEpIDs,
			&extraWBRecs, &extraWBObjs, &extraWBRevs, nil); err != nil {
			return nil, err
		}
		extraWBRecs = uniqueStrings(extraWBRecs)
		if len(extraWBRecs) > 0 {
			wbRecordIDs = append(wbRecordIDs, extraWBRecs...)
			wbObjectIDs = append(wbObjectIDs, extraWBObjs...)
			wbRevIDs = append(wbRevIDs, extraWBRevs...)
			if err := deleteByIn(conn, "work_bindings", "record_id", extraWBRecs); err != nil {
				return nil, err
			}
		}
		if err := collectScopedSources("task_id", deletedTaskIDs); err != nil {
			return nil, err
		}
	}
	deletedTaskRevIDs = uniqueStrings(deletedTaskRevIDs)
	episodeIDs = uniqueStrings(episodeIDs)
	episodeRevIDs = uniqueStrings(episodeRevIDs)
	attemptIDs = uniqueStrings(attemptIDs)
	attemptRevIDs = uniqueStrings(attemptRevIDs)
	resultEvIDs = uniqueStrings(resultEvIDs)
	resultEvRevIDs = uniqueStrings(resultEvRevIDs)
	artifactIDs = uniqueStrings(artifactIDs)
	artifactRevIDs = uniqueStrings(artifactRevIDs)
	wbRecordIDs = uniqueStrings(wbRecordIDs)
	wbObjectIDs = uniqueStrings(wbObjectIDs)
	wbRevIDs = uniqueStrings(wbRevIDs)
	fullyDeletedWBObjectIDs, err := filterAbsentIDs(conn, "work_bindings", "object_id", wbObjectIDs)
	if err != nil {
		return nil, err
	}

	// Delete collected source_records (Phase A + Phase B) and orphaned watermarks/capture_gaps.
	sourceObsIDs = uniqueStrings(sourceObsIDs)
	sourceReceiptIDs = uniqueStrings(sourceReceiptIDs)
	if err := deleteByIn(conn, "source_records", "source_observation_id", sourceObsIDs); err != nil {
		return nil, err
	}
	candidateSourceInstanceIDs := uniqueStrings(append(purgedSessionSourceInstanceIDs, srcRecInstanceIDs...))
	orphanSourceInstanceIDs, err := filterAbsentIDs(conn, "sessions", "source_instance_id", candidateSourceInstanceIDs)
	if err != nil {
		return nil, err
	}
	orphanSourceInstanceIDs, err = filterAbsentIDs(conn, "source_records", "source_instance_id", orphanSourceInstanceIDs)
	if err != nil {
		return nil, err
	}
	for _, tbl := range []string{"source_watermarks", "capture_gaps"} {
		if err := deleteByIn(conn, tbl, "source_instance_id", orphanSourceInstanceIDs); err != nil {
			return nil, err
		}
	}
	if err := deleteByIn(conn, "capture_gaps", "session_ref", purgedOnlySessionIDs); err != nil {
		return nil, err
	}

	// Collect & delete semantic_digests (by repo, worktree, episode, purged session source_instance_id, or deleted task).
	digestIDs, err := queryStringColumn(conn, `SELECT semantic_digest_id FROM semantic_digests WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	for _, f := range []struct {
		col string
		ids []string
	}{
		{"worktree_id", worktreeIDs},
		{"episode_id", episodeIDs},
		{"source_instance_id", purgedSessionSourceInstanceIDs},
		{"task_id", deletedTaskIDs},
	} {
		if err := appendScopedColumnBy(conn, repoID, "semantic_digests", "semantic_digest_id", f.col, f.ids, &digestIDs); err != nil {
			return nil, err
		}
	}
	digestIDs = uniqueStrings(digestIDs)
	if err := deleteByIn(conn, "semantic_digests", "semantic_digest_id", digestIDs); err != nil {
		return nil, err
	}

	// Collect & delete atoms (by repository_id, worktree_id, or deleted R1-exclusive task_id).
	atomIDs, atomRevIDs, err := queryStringPairs(conn, `SELECT atom_id, revision_id FROM atoms WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	if err := appendScopedPairsBy(conn, repoID, "atoms", "atom_id", "revision_id", "worktree_id", worktreeIDs, &atomIDs, &atomRevIDs); err != nil {
		return nil, err
	}
	if err := appendScopedPairsBy(conn, repoID, "atoms", "atom_id", "revision_id", "task_id", deletedTaskIDs, &atomIDs, &atomRevIDs); err != nil {
		return nil, err
	}
	atomIDs = uniqueStrings(atomIDs)
	atomRevIDs = uniqueStrings(atomRevIDs)
	if err := deleteByIn(conn, "atoms", "revision_id", atomRevIDs); err != nil {
		return nil, err
	}
	fullyDeletedAtomIDs, err := filterAbsentIDs(conn, "atoms", "atom_id", atomIDs)
	if err != nil {
		return nil, err
	}

	// Collect & delete procedures (by repository_id or worktree_id) plus state events, usages, and negative evidence.
	procIDs, procRevIDs, err := queryStringPairs(conn, `SELECT procedure_id, revision_id FROM procedures WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	if err := appendScopedPairsBy(
		conn, repoID, "procedures", "procedure_id", "revision_id", "worktree_id",
		worktreeIDs, &procIDs, &procRevIDs,
	); err != nil {
		return nil, err
	}
	procIDs = uniqueStrings(procIDs)
	procRevIDs = uniqueStrings(procRevIDs)
	if err := deleteByIn(conn, "procedures", "revision_id", procRevIDs); err != nil {
		return nil, err
	}
	for _, tbl := range []string{"procedure_state_events", "procedure_usages", "procedure_negative_evidence"} {
		if err := deleteByIn(conn, tbl, "procedure_revision_id", procRevIDs); err != nil {
			return nil, err
		}
	}
	fullyDeletedProcIDs, err := filterAbsentIDs(conn, "procedures", "procedure_id", procIDs)
	if err != nil {
		return nil, err
	}
	for _, tbl := range []string{"procedure_usages", "procedure_negative_evidence"} {
		if err := execSQL(conn, `DELETE FROM `+tbl+` WHERE repository_id = ?`, repoID); err != nil {
			return nil, err
		}
		if err := deleteScopedByIn(conn, repoID, tbl, "worktree_id", worktreeIDs); err != nil {
			return nil, err
		}
		if err := deleteScopedByIn(conn, repoID, tbl, "task_id", deletedTaskIDs); err != nil {
			return nil, err
		}
	}
	if err := deleteScopedByIn(conn, repoID, "procedure_usages", "workstream_id", workstreamIDs); err != nil {
		return nil, err
	}

	// Collect & delete repo-local core_memberships and owned support_contracts.
	coreMemIDs, coreMemRevIDs, coreMemSCRefs, err := queryStringTriples(conn, `
		SELECT core_membership_id, membership_revision_id, support_contract_ref
		FROM core_memberships WHERE repository_id = ?
	`, repoID)
	if err != nil {
		return nil, err
	}
	if err := forEachChunk(atomRevIDs, 256, func(chunk []string) error {
		args := append([]any{repoID}, stringsToAny(chunk)...)
		ids, revs, scs, err := queryStringTriples(conn, `
			SELECT core_membership_id, membership_revision_id, support_contract_ref
			FROM core_memberships
			WHERE scope_kind <> 'global'
			  AND (repository_id IS NULL OR repository_id = ?)
			  AND atom_revision_id IN (`+placeholders(len(chunk))+`)
		`, args...)
		if err != nil {
			return err
		}
		coreMemIDs = append(coreMemIDs, ids...)
		coreMemRevIDs = append(coreMemRevIDs, revs...)
		coreMemSCRefs = append(coreMemSCRefs, scs...)
		return nil
	}); err != nil {
		return nil, err
	}
	coreMemIDs = uniqueStrings(coreMemIDs)
	coreMemRevIDs = uniqueStrings(coreMemRevIDs)
	coreMemSCRefs = uniqueStrings(coreMemSCRefs)
	if err := deleteByIn(conn, "core_memberships", "membership_revision_id", coreMemRevIDs); err != nil {
		return nil, err
	}
	fullyDeletedCoreMemIDs, err := filterAbsentIDs(conn, "core_memberships", "core_membership_id", coreMemIDs)
	if err != nil {
		return nil, err
	}

	ownedContractSuccessors := uniqueStrings(concatSlices(
		fullyDeletedAtomIDs, atomRevIDs, fullyDeletedProcIDs, procRevIDs, fullyDeletedCoreMemIDs, coreMemRevIDs,
	))
	var ownedContractIDs []string
	if err := forEachChunk(ownedContractSuccessors, 256, func(chunk []string) error {
		rows, err := queryStringColumn(conn, `
			SELECT support_contract_revision_id FROM support_contracts
			WHERE successor_ref IN (`+placeholders(len(chunk))+`)
		`, stringsToAny(chunk)...)
		if err != nil {
			return err
		}
		ownedContractIDs = append(ownedContractIDs, rows...)
		return nil
	}); err != nil {
		return nil, err
	}
	if err := forEachChunk(coreMemSCRefs, 256, func(chunk []string) error {
		rows, err := queryStringColumn(conn, `
			SELECT support_contract_revision_id FROM support_contracts
			WHERE support_contract_revision_id IN (`+placeholders(len(chunk))+`)
		`, stringsToAny(chunk)...)
		if err != nil {
			return err
		}
		ownedContractIDs = append(ownedContractIDs, rows...)
		return nil
	}); err != nil {
		return nil, err
	}
	ownedContractIDs = uniqueStrings(ownedContractIDs)
	if err := deleteByIn(conn, "support_contracts", "support_contract_revision_id", ownedContractIDs); err != nil {
		return nil, err
	}

	// Collect & delete proposals (by repo, worktree, deleted task, or non-global target/base_revision of deleted entities) + proposal_audits.
	propIDs, propRevIDs, err := queryStringPairs(conn, `SELECT proposal_id, proposal_revision_id FROM proposals WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	if err := appendScopedPairsBy(
		conn, repoID, "proposals", "proposal_id", "proposal_revision_id", "worktree_id",
		worktreeIDs, &propIDs, &propRevIDs,
	); err != nil {
		return nil, err
	}
	if err := appendScopedPairsBy(
		conn, repoID, "proposals", "proposal_id", "proposal_revision_id", "task_id",
		deletedTaskIDs, &propIDs, &propRevIDs,
	); err != nil {
		return nil, err
	}
	if err := forEachChunk(ownedContractSuccessors, 128, func(chunk []string) error {
		ph := placeholders(len(chunk))
		args := append([]any{repoID}, append(stringsToAny(chunk), stringsToAny(chunk)...)...)
		ids, revs, err := queryStringPairs(conn, `
			SELECT proposal_id, proposal_revision_id FROM proposals
			WHERE (scope_kind IS NULL OR scope_kind <> 'global')
			  AND (repository_id IS NULL OR repository_id = ?)
			  AND (target_id IN (`+ph+`) OR base_revision_id IN (`+ph+`))
		`, args...)
		if err != nil {
			return err
		}
		propIDs = append(propIDs, ids...)
		propRevIDs = append(propRevIDs, revs...)
		return nil
	}); err != nil {
		return nil, err
	}
	propIDs = uniqueStrings(propIDs)
	propRevIDs = uniqueStrings(propRevIDs)
	if err := deleteByIn(conn, "proposals", "proposal_revision_id", propRevIDs); err != nil {
		return nil, err
	}
	fullyDeletedPropIDs, err := filterAbsentIDs(conn, "proposals", "proposal_id", propIDs)
	if err != nil {
		return nil, err
	}

	// Delete recall_triggers, recall_needs, and recall_ledger_events for the full repo closure.
	if err := execSQL(conn, `DELETE FROM recall_triggers WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	triggerSourceRevs := uniqueStrings(concatSlices(ownedContractSuccessors, episodeRevIDs, digestIDs))
	for _, f := range []struct {
		col string
		ids []string
	}{
		{"worktree_id", worktreeIDs},
		{"task_id", deletedTaskIDs},
		{"source_revision_id", triggerSourceRevs},
	} {
		if err := deleteScopedByIn(conn, repoID, "recall_triggers", f.col, f.ids); err != nil {
			return nil, err
		}
	}

	needIDs, err := queryStringColumn(conn, `SELECT recall_need_id FROM recall_needs WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	for _, f := range []struct {
		col string
		ids []string
	}{
		{"worktree_id", worktreeIDs},
		{"workstream_id", workstreamIDs},
		{"episode_revision_id", episodeRevIDs},
		{"task_id", deletedTaskIDs},
		{"session_id", purgedOnlySessionIDs},
	} {
		if err := appendScopedColumnBy(conn, repoID, "recall_needs", "recall_need_id", f.col, f.ids, &needIDs); err != nil {
			return nil, err
		}
	}
	needIDs = uniqueStrings(needIDs)
	for _, tbl := range []string{"recall_ledger_events", "recall_needs"} {
		if err := deleteByIn(conn, tbl, "recall_need_id", needIDs); err != nil {
			return nil, err
		}
	}

	// Clean vitality, proposal_audits, negative pairs, relations.
	if err := forEachChunk(fullyDeletedAtomIDs, 256, func(chunk []string) error {
		q := `DELETE FROM memory_vitality WHERE object_kind = 'atom' AND object_id IN (` + placeholders(len(chunk)) + `)`
		return execSQL(conn, q, stringsToAny(chunk)...)
	}); err != nil {
		return nil, err
	}
	if err := forEachChunk(fullyDeletedProcIDs, 256, func(chunk []string) error {
		q := `DELETE FROM memory_vitality WHERE object_kind = 'procedure' AND object_id IN (` + placeholders(len(chunk)) + `)`
		return execSQL(conn, q, stringsToAny(chunk)...)
	}); err != nil {
		return nil, err
	}
	negPairIDs := uniqueStrings(concatSlices(fullyDeletedAtomIDs, atomRevIDs, fullyDeletedProcIDs, procRevIDs))
	if err := forEachChunk(negPairIDs, 64, func(chunk []string) error {
		ph := placeholders(len(chunk))
		cArgs := stringsToAny(chunk)
		args := make([]any, 0, len(cArgs)*4)
		args = append(args, cArgs...)
		args = append(args, cArgs...)
		args = append(args, cArgs...)
		args = append(args, cArgs...)
		return execSQL(conn, `
			DELETE FROM deep_dream_negative_pairs
			WHERE left_id IN (`+ph+`) OR right_id IN (`+ph+`)
			   OR left_rev IN (`+ph+`) OR right_rev IN (`+ph+`)
		`, args...)
	}); err != nil {
		return nil, err
	}
	if err := deleteByIn(conn, "proposal_audits", "proposal_id", fullyDeletedPropIDs); err != nil {
		return nil, err
	}

	allClosedIDs := uniqueStrings(concatSlices(
		[]string{repoID},
		worktreeIDs, capInvJobIDs, sourceObsIDs, sourceReceiptIDs,
		workstreamIDs, workstreamRevIDs, episodeIDs, episodeRevIDs, digestIDs,
		attemptIDs, attemptRevIDs, artifactIDs, artifactRevIDs, resultEvIDs, resultEvRevIDs,
		wbRecordIDs, wbRevIDs, fullyDeletedWBObjectIDs,
		deletedTaskIDs, deletedTaskRevIDs,
		fullyDeletedAtomIDs, atomRevIDs, fullyDeletedProcIDs, procRevIDs,
		fullyDeletedPropIDs, propRevIDs, fullyDeletedCoreMemIDs, coreMemRevIDs, ownedContractIDs,
	))
	if err := forEachChunk(allClosedIDs, 256, func(chunk []string) error {
		ph := placeholders(len(chunk))
		cArgs := append(stringsToAny(chunk), stringsToAny(chunk)...)
		return execSQL(conn, `DELETE FROM relations WHERE source_id IN (`+ph+`) OR target_id IN (`+ph+`)`, cArgs...)
	}); err != nil {
		return nil, err
	}

	// Delete search_fts + search_docs for the full repository closure -> ON DELETE CASCADE wipes search_vectors!
	deletedDocs, err := deleteSearchDocsConnWhere(conn, `repository_id = ?`, []any{repoID})
	if err != nil {
		return nil, err
	}
	for _, f := range []struct {
		col string
		ids []string
	}{
		{"worktree_id", worktreeIDs},
		{"task_id", deletedTaskIDs},
	} {
		if err := forEachChunk(f.ids, 256, func(chunk []string) error {
			args := append([]any{repoID}, stringsToAny(chunk)...)
			n, err := deleteSearchDocsConnWhere(conn, `(repository_id IS NULL OR repository_id = ?) AND `+f.col+` IN (`+placeholders(len(chunk))+`)`, args)
			deletedDocs += n
			return err
		}); err != nil {
			return nil, err
		}
	}
	surfDocIDs := make([]string, 0, len(sourceObsIDs))
	for _, obsID := range sourceObsIDs {
		surfDocIDs = append(surfDocIDs, "surf:"+obsID)
	}
	searchClosedIDs := uniqueStrings(concatSlices(allClosedIDs, surfDocIDs))
	if err := forEachChunk(searchClosedIDs, 100, func(chunk []string) error {
		ph := placeholders(len(chunk))
		cArgs := stringsToAny(chunk)
		args := make([]any, 0, len(cArgs)*3)
		args = append(args, cArgs...)
		args = append(args, cArgs...)
		args = append(args, cArgs...)
		n, err := deleteSearchDocsConnWhere(conn, `doc_id IN (`+ph+`) OR candidate_id IN (`+ph+`) OR source_ref IN (`+ph+`)`, args)
		deletedDocs += n
		return err
	}); err != nil {
		return nil, err
	}

	// Revoke active (queued/leased) jobs targeting this repository or its closed entities.
	revokedJSON := fmt.Sprintf(`{"reason":"revoked","repository_id":%q}`, repoID)
	revokedCount := 0
	for start := 0; start < len(allClosedIDs); start += 64 {
		end := min(start+64, len(allClosedIDs))
		chunk := allClosedIDs[start:end]
		var jConds []string
		var jArgs []any
		jArgs = append(jArgs, revokedJSON, seq)
		for _, id := range chunk {
			jConds = append(jConds, `target_revision = ? OR instr(idempotency_key, ?) > 0`)
			jArgs = append(jArgs, id, id)
		}
		if err := execSQL(conn, `
			UPDATE jobs
			SET state = 'failed', lease_until_us = NULL, terminal_json = ?, updated_seq = ?
			WHERE state IN ('queued', 'leased') AND (`+strings.Join(jConds, ` OR `)+`)
		`, jArgs...); err != nil {
			return nil, err
		}
		revokedCount += int(conn.Changes())
	}

	// Stage 4: purged (permanent tombstone).
	if err := execSQL(conn, `
		UPDATE scope_purges
		SET stage = 'purged', terminal_audit_ref = ?, updated_seq = ?
		WHERE repository_id = ?
	`, purgeJobID, seq, repoID); err != nil {
		return nil, err
	}

	return &PurgeRepositoryResult{
		RepositoryID:       repoID,
		DeletionGeneration: deletionGen,
		PurgeJobID:         purgeJobID,
		Stage:              "purged",
		DeletedSearchDocs:  deletedDocs,
		RevokedJobs:        revokedCount,
	}, nil
}

// ============================================================================
// Tombstone Queries
// ============================================================================

func (r *ReadTx) ListObjectDeletions() ([]ObjectDeletion, error) {
	return listObjectDeletionsConn(r.conn)
}

func (r *ReadTx) ListScopePurges() ([]ScopePurge, error) {
	return listScopePurgesConn(r.conn)
}

func (r *ReadTx) ListSuppressionHashes() ([]SuppressionHash, error) {
	return listSuppressionHashesConn(r.conn)
}

func (r *ReadTx) IsRepositoryPurged(repositoryID string) (bool, error) {
	n, err := querySingleInt64(r.conn, `SELECT COUNT(*) FROM scope_purges WHERE repository_id = ?`, repositoryID)
	return n > 0, err
}

func listObjectDeletionsConn(conn *sqlite3.Conn) ([]ObjectDeletion, error) {
	stmt, _, err := conn.Prepare(`
		SELECT target_kind, target_id, phase, deletion_generation, purge_job_id, purge_job_audit_ref,
		       semantic_kind_hash, canonical_payload_hash, scope_identity_hash, source_derivation_guard_hash,
		       exact_revision_ids_json, recorded_at_us, updated_seq, payload_json
		FROM object_deletions
		ORDER BY deletion_generation ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make([]ObjectDeletion, 0)
	for stmt.Step() {
		out = append(out, ObjectDeletion{
			TargetKind:                stmt.ColumnText(0),
			TargetID:                  stmt.ColumnText(1),
			Phase:                     stmt.ColumnText(2),
			DeletionGeneration:        stmt.ColumnInt64(3),
			PurgeJobID:                stmt.ColumnText(4),
			PurgeJobAuditRef:          scanNullText(stmt, 5),
			SemanticKindHash:          stmt.ColumnText(6),
			CanonicalPayloadHash:      stmt.ColumnText(7),
			ScopeIdentityHash:         stmt.ColumnText(8),
			SourceDerivationGuardHash: stmt.ColumnText(9),
			ExactRevisionIDsJSON:      stmt.ColumnText(10),
			RecordedAtUS:              stmt.ColumnInt64(11),
			UpdatedSeq:                stmt.ColumnInt64(12),
			PayloadJSON:               stmt.ColumnText(13),
		})
	}
	return out, stmt.Err()
}

func listScopePurgesConn(conn *sqlite3.Conn) ([]ScopePurge, error) {
	stmt, _, err := conn.Prepare(`
		SELECT repository_id, repository_revision, stage, confirmation_frontier,
		       deletion_generation, next_ordinal, purge_job_id, terminal_audit_ref,
		       recorded_at_us, updated_seq, payload_json
		FROM scope_purges
		ORDER BY deletion_generation ASC
	`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make([]ScopePurge, 0)
	for stmt.Step() {
		out = append(out, ScopePurge{
			RepositoryID:         stmt.ColumnText(0),
			RepositoryRevision:   stmt.ColumnInt64(1),
			Stage:                stmt.ColumnText(2),
			ConfirmationFrontier: stmt.ColumnInt64(3),
			DeletionGeneration:   stmt.ColumnInt64(4),
			NextOrdinal:          stmt.ColumnInt64(5),
			PurgeJobID:           stmt.ColumnText(6),
			TerminalAuditRef:     scanNullText(stmt, 7),
			RecordedAtUS:         stmt.ColumnInt64(8),
			UpdatedSeq:           stmt.ColumnInt64(9),
			PayloadJSON:          stmt.ColumnText(10),
		})
	}
	return out, stmt.Err()
}

func listSuppressionHashesConn(conn *sqlite3.Conn) ([]SuppressionHash, error) {
	stmt, _, err := conn.Prepare(`SELECT ref_hash, target_kind, target_id FROM suppression_hashes ORDER BY ref_hash ASC`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	out := make([]SuppressionHash, 0)
	for stmt.Step() {
		out = append(out, SuppressionHash{
			RefHash:    stmt.ColumnText(0),
			TargetKind: stmt.ColumnText(1),
			TargetID:   stmt.ColumnText(2),
		})
	}
	return out, stmt.Err()
}

func deleteSearchDocsConnWhere(conn *sqlite3.Conn, whereSQL string, args []any) (int, error) {
	stmt, _, err := conn.Prepare(`SELECT rowid, doc_id FROM search_docs WHERE ` + whereSQL)
	if err != nil {
		return 0, err
	}
	if err := bindAnyArgs(stmt, args); err != nil {
		stmt.Close()
		return 0, err
	}
	type pair struct {
		rowID int64
		docID string
	}
	var pairs []pair
	for stmt.Step() {
		pairs = append(pairs, pair{rowID: stmt.ColumnInt64(0), docID: stmt.ColumnText(1)})
	}
	if err := stmt.Err(); err != nil {
		stmt.Close()
		return 0, err
	}
	stmt.Close()
	if len(pairs) == 0 {
		return 0, nil
	}

	ftsDel, _, err := conn.Prepare(`DELETE FROM search_fts WHERE rowid = ?`)
	if err != nil {
		return 0, err
	}
	defer ftsDel.Close()

	docDel, _, err := conn.Prepare(`DELETE FROM search_docs WHERE doc_id = ?`)
	if err != nil {
		return 0, err
	}
	defer docDel.Close()

	for _, p := range pairs {
		ftsDel.BindInt64(1, p.rowID)
		if err := ftsDel.Exec(); err != nil {
			return 0, err
		}
		if err := ftsDel.Reset(); err != nil {
			return 0, err
		}
		docDel.BindText(1, p.docID)
		if err := docDel.Exec(); err != nil {
			return 0, err
		}
		if err := docDel.Reset(); err != nil {
			return 0, err
		}
	}
	return len(pairs), nil
}

func queryStringColumn(conn *sqlite3.Conn, q string, args ...any) ([]string, error) {
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, args); err != nil {
		return nil, err
	}
	out := make([]string, 0)
	for stmt.Step() {
		if stmt.ColumnType(0) != sqlite3.NULL {
			out = append(out, stmt.ColumnText(0))
		}
	}
	return out, stmt.Err()
}

func queryStringPairs(conn *sqlite3.Conn, q string, args ...any) ([]string, []string, error) {
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return nil, nil, err
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, args); err != nil {
		return nil, nil, err
	}
	var c0, c1 []string
	for stmt.Step() {
		if stmt.ColumnType(0) != sqlite3.NULL {
			c0 = append(c0, stmt.ColumnText(0))
		}
		if stmt.ColumnType(1) != sqlite3.NULL {
			c1 = append(c1, stmt.ColumnText(1))
		}
	}
	return c0, c1, stmt.Err()
}

func queryStringTriples(conn *sqlite3.Conn, q string, args ...any) ([]string, []string, []string, error) {
	stmt, _, err := conn.Prepare(q)
	if err != nil {
		return nil, nil, nil, err
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, args); err != nil {
		return nil, nil, nil, err
	}
	var c0, c1, c2 []string
	for stmt.Step() {
		if stmt.ColumnType(0) != sqlite3.NULL {
			c0 = append(c0, stmt.ColumnText(0))
		}
		if stmt.ColumnType(1) != sqlite3.NULL {
			c1 = append(c1, stmt.ColumnText(1))
		}
		if stmt.ColumnType(2) != sqlite3.NULL {
			c2 = append(c2, stmt.ColumnText(2))
		}
	}
	return c0, c1, c2, stmt.Err()
}

func forEachChunk(ids []string, chunkSize int, fn func(chunk []string) error) error {
	if len(ids) == 0 {
		return nil
	}
	if chunkSize <= 0 {
		chunkSize = 256
	}
	for start := 0; start < len(ids); start += chunkSize {
		end := min(start+chunkSize, len(ids))
		if err := fn(ids[start:end]); err != nil {
			return err
		}
	}
	return nil
}

func appendScopedColumnBy(conn *sqlite3.Conn, repoID, table, selectCol, filterCol string, ids []string, dst *[]string) error {
	return forEachChunk(ids, 256, func(chunk []string) error {
		args := append([]any{repoID}, stringsToAny(chunk)...)
		rows, err := queryStringColumn(conn, `
			SELECT DISTINCT `+selectCol+` FROM `+table+`
			WHERE (repository_id IS NULL OR repository_id = ?) AND `+filterCol+` IN (`+placeholders(len(chunk))+`)
		`, args...)
		if err != nil {
			return err
		}
		*dst = append(*dst, rows...)
		return nil
	})
}

func appendPairsBy(conn *sqlite3.Conn, table, col0, col1, filterCol string, ids []string, dst0, dst1 *[]string) error {
	return forEachChunk(ids, 256, func(chunk []string) error {
		c0, c1, err := queryStringPairs(conn, `
			SELECT `+col0+`, `+col1+` FROM `+table+`
			WHERE `+filterCol+` IN (`+placeholders(len(chunk))+`)
		`, stringsToAny(chunk)...)
		if err != nil {
			return err
		}
		*dst0 = append(*dst0, c0...)
		*dst1 = append(*dst1, c1...)
		return nil
	})
}

func appendScopedPairsBy(conn *sqlite3.Conn, repoID, table, col0, col1, filterCol string, ids []string, dst0, dst1 *[]string) error {
	return forEachChunk(ids, 256, func(chunk []string) error {
		args := append([]any{repoID}, stringsToAny(chunk)...)
		c0, c1, err := queryStringPairs(conn, `
			SELECT `+col0+`, `+col1+` FROM `+table+`
			WHERE (repository_id IS NULL OR repository_id = ?) AND `+filterCol+` IN (`+placeholders(len(chunk))+`)
		`, args...)
		if err != nil {
			return err
		}
		*dst0 = append(*dst0, c0...)
		*dst1 = append(*dst1, c1...)
		return nil
	})
}

func deleteByIn(conn *sqlite3.Conn, table, col string, ids []string) error {
	return forEachChunk(ids, 256, func(chunk []string) error {
		return execSQL(conn, `DELETE FROM `+table+` WHERE `+col+` IN (`+placeholders(len(chunk))+`)`, stringsToAny(chunk)...)
	})
}

func deleteScopedByIn(conn *sqlite3.Conn, repoID, table, filterCol string, ids []string) error {
	return forEachChunk(ids, 256, func(chunk []string) error {
		args := append([]any{repoID}, stringsToAny(chunk)...)
		return execSQL(conn, `
			DELETE FROM `+table+`
			WHERE (repository_id IS NULL OR repository_id = ?)
			  AND `+filterCol+` IN (`+placeholders(len(chunk))+`)
		`, args...)
	})
}

func filterAbsentIDs(conn *sqlite3.Conn, table, col string, ids []string) ([]string, error) {
	ids = uniqueStrings(ids)
	if len(ids) == 0 {
		return nil, nil
	}
	present := make(map[string]struct{})
	if err := forEachChunk(ids, 256, func(chunk []string) error {
		rows, err := queryStringColumn(conn, `
			SELECT DISTINCT `+col+` FROM `+table+`
			WHERE `+col+` IN (`+placeholders(len(chunk))+`)
		`, stringsToAny(chunk)...)
		if err != nil {
			return err
		}
		for _, r := range rows {
			present[r] = struct{}{}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := present[id]; !ok {
			out = append(out, id)
		}
	}
	return out, nil
}

func stringsToAny(xs []string) []any {
	out := make([]any, len(xs))
	for i, s := range xs {
		out[i] = s
	}
	return out
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedKeysMap[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func uniqueStrings(xs []string) []string {
	if len(xs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(xs))
	out := make([]string, 0, len(xs))
	for _, s := range xs {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func concatSlices(groups ...[]string) []string {
	total := 0
	for _, g := range groups {
		total += len(g)
	}
	out := make([]string, 0, total)
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

func toStringSet(xs []string) map[string]struct{} {
	out := make(map[string]struct{}, len(xs))
	for _, s := range xs {
		if s != "" {
			out[s] = struct{}{}
		}
	}
	return out
}

type taskScopeMembershipPayload struct {
	RepositoryInstanceID *string  `json:"repository_instance_id"`
	RepositoryID         *string  `json:"repository_id"`
	WorktreeInstanceID   *string  `json:"worktree_instance_id"`
	WorktreeInstanceIDs  []string `json:"worktree_instance_ids"`
	WorktreeID           *string  `json:"worktree_id"`
	WorktreeIDs          []string `json:"worktree_ids"`
}

func (m taskScopeMembershipPayload) repoIDs() []string {
	var out []string
	if m.RepositoryInstanceID != nil && *m.RepositoryInstanceID != "" {
		out = append(out, *m.RepositoryInstanceID)
	}
	if m.RepositoryID != nil && *m.RepositoryID != "" {
		out = append(out, *m.RepositoryID)
	}
	return out
}

func (m taskScopeMembershipPayload) worktreeIDs() []string {
	var out []string
	if m.WorktreeInstanceID != nil && *m.WorktreeInstanceID != "" {
		out = append(out, *m.WorktreeInstanceID)
	}
	if m.WorktreeID != nil && *m.WorktreeID != "" {
		out = append(out, *m.WorktreeID)
	}
	for _, id := range m.WorktreeInstanceIDs {
		if id != "" {
			out = append(out, id)
		}
	}
	for _, id := range m.WorktreeIDs {
		if id != "" {
			out = append(out, id)
		}
	}
	return out
}

type taskTopLevelScopePayload struct {
	RepositoryInstanceID string `json:"repository_instance_id"`
	RepositoryID         string `json:"repository_id"`
	WorktreeInstanceID   string `json:"worktree_instance_id"`
	WorktreeID           string `json:"worktree_id"`
}

type taskScopePayload struct {
	taskScopeMembershipPayload
	Scope            *taskTopLevelScopePayload    `json:"scope"`
	ScopeMemberships []taskScopeMembershipPayload `json:"scope_memberships"`
}

func (p taskScopePayload) topLevelRepoIDs() []string {
	out := p.taskScopeMembershipPayload.repoIDs()
	if p.Scope != nil {
		if p.Scope.RepositoryInstanceID != "" {
			out = append(out, p.Scope.RepositoryInstanceID)
		}
		if p.Scope.RepositoryID != "" {
			out = append(out, p.Scope.RepositoryID)
		}
	}
	return out
}

func (p taskScopePayload) topLevelWorktreeIDs() []string {
	out := p.taskScopeMembershipPayload.worktreeIDs()
	if p.Scope != nil {
		if p.Scope.WorktreeInstanceID != "" {
			out = append(out, p.Scope.WorktreeInstanceID)
		}
		if p.Scope.WorktreeID != "" {
			out = append(out, p.Scope.WorktreeID)
		}
	}
	return out
}

func collectTaskIDsByScopeMemberships(
	conn *sqlite3.Conn,
	repoID string,
	worktreeSet map[string]struct{},
) ([]string, error) {
	stmt, _, err := conn.Prepare(`SELECT task_id, payload_json FROM tasks`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	var matched []string
	for stmt.Step() {
		tid := stmt.ColumnText(0)
		if tid == "" {
			continue
		}
		var tp taskScopePayload
		if json.Unmarshal([]byte(stmt.ColumnText(1)), &tp) != nil || len(tp.ScopeMemberships) == 0 {
			continue
		}
		if scopeMembershipsMatchTarget(tp.ScopeMemberships, repoID, worktreeSet) {
			matched = append(matched, tid)
		}
	}
	return uniqueStrings(matched), stmt.Err()
}

func scopeMembershipsMatchTarget(
	memberships []taskScopeMembershipPayload,
	repoID string,
	worktreeSet map[string]struct{},
) bool {
	for _, m := range memberships {
		for _, rid := range m.repoIDs() {
			if rid == repoID {
				return true
			}
		}
		for _, wid := range m.worktreeIDs() {
			if _, ok := worktreeSet[wid]; ok {
				return true
			}
		}
	}
	return false
}

func taskHasSurvivingScopeMembership(
	conn *sqlite3.Conn,
	taskID string,
	purgedRepoSet map[string]struct{},
	targetWorktreeSet map[string]struct{},
	survivingWorktreeSet map[string]struct{},
) (bool, error) {
	stmt, _, err := conn.Prepare(`SELECT payload_json FROM tasks WHERE task_id = ?`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, taskID)
	for stmt.Step() {
		var tp taskScopePayload
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &tp) != nil || len(tp.ScopeMemberships) == 0 {
			continue
		}
		if scopeMembershipsHaveSurvivor(tp.ScopeMemberships, purgedRepoSet, targetWorktreeSet, survivingWorktreeSet) {
			return true, nil
		}
	}
	return false, stmt.Err()
}

func scopeMembershipsHaveSurvivor(
	memberships []taskScopeMembershipPayload,
	purgedRepoSet map[string]struct{},
	targetWorktreeSet map[string]struct{},
	survivingWorktreeSet map[string]struct{},
) bool {
	for _, m := range memberships {
		repos := m.repoIDs()
		wts := m.worktreeIDs()
		if len(repos) > 0 {
			for _, rid := range repos {
				if _, purged := purgedRepoSet[rid]; !purged {
					return true
				}
			}
			for _, wid := range wts {
				if _, live := survivingWorktreeSet[wid]; live {
					return true
				}
			}
			continue
		}
		for _, wid := range wts {
			if _, isTarget := targetWorktreeSet[wid]; !isTarget {
				return true
			}
		}
	}
	return false
}

const (
	survivingWorkstreamCond = `(w.repository_id IS NULL OR NOT EXISTS (` +
		`SELECT 1 FROM scope_purges sp WHERE sp.repository_id = w.repository_id))`
	survivingEpisodeCond = `(` +
		`(e.repository_id IS NOT NULL AND NOT EXISTS (` +
		`SELECT 1 FROM scope_purges sp WHERE sp.repository_id = e.repository_id))` +
		` OR e.worktree_id IS NOT NULL` +
		` OR EXISTS (SELECT 1 FROM workstreams w WHERE w.workstream_id = e.workstream_id AND ` +
		survivingWorkstreamCond + `)` +
		` OR EXISTS (SELECT 1 FROM episode_sessions es JOIN sessions s` +
		` ON s.session_id = es.session_id WHERE es.episode_id = e.episode_id)` +
		`)`
)

func taskHasSurvivingWorkRefs(conn *sqlite3.Conn, taskID string) (bool, error) {
	remWS, err := querySingleInt64(conn, `
		SELECT COUNT(*) FROM workstreams w
		WHERE w.task_id = ? AND `+survivingWorkstreamCond, taskID)
	if err != nil || remWS > 0 {
		return remWS > 0, err
	}
	remEP, err := querySingleInt64(conn, `
		SELECT COUNT(*) FROM work_episodes e
		WHERE e.task_id = ? AND `+survivingEpisodeCond, taskID)
	if err != nil || remEP > 0 {
		return remEP > 0, err
	}
	remAtt, err := querySingleInt64(conn, `
		SELECT COUNT(*) FROM work_attempts a
		WHERE a.task_id = ?
		  AND (
			(a.repository_id IS NOT NULL AND NOT EXISTS (
				SELECT 1 FROM scope_purges sp WHERE sp.repository_id = a.repository_id
			))
			OR a.worktree_id IS NOT NULL
			OR EXISTS (
				SELECT 1 FROM workstreams w
				WHERE w.workstream_id = a.workstream_id AND `+survivingWorkstreamCond+`
			)
			OR (a.episode_id IS NOT NULL AND EXISTS (
				SELECT 1 FROM work_episodes e
				WHERE e.episode_id = a.episode_id AND `+survivingEpisodeCond+`
			))
		  )`, taskID)
	if err != nil || remAtt > 0 {
		return remAtt > 0, err
	}
	remWB, err := querySingleInt64(conn, `
		SELECT COUNT(*) FROM work_bindings wb
		WHERE wb.primary_task_id = ?
		  AND (
			(wb.repository_id IS NOT NULL AND NOT EXISTS (
				SELECT 1 FROM scope_purges sp WHERE sp.repository_id = wb.repository_id
			))
			OR wb.worktree_id IS NOT NULL
			OR (wb.primary_workstream_id IS NOT NULL AND EXISTS (
				SELECT 1 FROM workstreams w
				WHERE w.workstream_id = wb.primary_workstream_id AND `+survivingWorkstreamCond+`
			))
			OR (wb.episode_id IS NOT NULL AND EXISTS (
				SELECT 1 FROM work_episodes e
				WHERE e.episode_id = wb.episode_id AND `+survivingEpisodeCond+`
			))
		  )`, taskID)
	return remWB > 0, err
}

func collectWorkBindings(
	conn *sqlite3.Conn,
	whereSQL string,
	args []any,
	recIDs, objIDs, revIDs, taskIDs *[]string,
) error {
	stmt, _, err := conn.Prepare(`
		SELECT record_id, object_id, revision_id, primary_task_id
		FROM work_bindings
		WHERE ` + whereSQL)
	if err != nil {
		return err
	}
	defer stmt.Close()
	if err := bindAnyArgs(stmt, args); err != nil {
		return err
	}
	for stmt.Step() {
		*recIDs = append(*recIDs, stmt.ColumnText(0))
		*objIDs = append(*objIDs, stmt.ColumnText(1))
		*revIDs = append(*revIDs, stmt.ColumnText(2))
		if taskIDs != nil && stmt.ColumnType(3) != sqlite3.NULL {
			*taskIDs = append(*taskIDs, stmt.ColumnText(3))
		}
	}
	return stmt.Err()
}

func collectScopedWorkBindingsBy(
	conn *sqlite3.Conn,
	repoID, filterCol string,
	ids []string,
	recIDs, objIDs, revIDs, taskIDs *[]string,
) error {
	return forEachChunk(ids, 256, func(chunk []string) error {
		args := append([]any{repoID}, stringsToAny(chunk)...)
		where := `(repository_id IS NULL OR repository_id = ?) AND ` +
			filterCol + ` IN (` + placeholders(len(chunk)) + `)`
		return collectWorkBindings(conn, where, args, recIDs, objIDs, revIDs, taskIDs)
	})
}
