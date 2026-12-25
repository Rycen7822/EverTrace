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
	switch req.TargetKind {
	case "atom":
		if err := execSQL(conn, `DELETE FROM atoms WHERE atom_id = ?`, req.TargetID); err != nil {
			return nil, err
		}
		if len(revs) > 0 {
			if err := execSQL(conn, `DELETE FROM core_memberships WHERE atom_revision_id IN (`+placeholders(len(revs))+`)`, stringsToAny(revs)...); err != nil {
				return nil, err
			}
		}
	case "procedure":
		if err := execSQL(conn, `DELETE FROM procedures WHERE procedure_id = ?`, req.TargetID); err != nil {
			return nil, err
		}
		if len(revs) > 0 {
			ph := placeholders(len(revs))
			revArgs := stringsToAny(revs)
			if err := execSQL(conn, `DELETE FROM procedure_state_events WHERE procedure_revision_id IN (`+ph+`)`, revArgs...); err != nil {
				return nil, err
			}
			if err := execSQL(conn, `DELETE FROM procedure_usages WHERE procedure_revision_id IN (`+ph+`)`, revArgs...); err != nil {
				return nil, err
			}
			if err := execSQL(conn, `DELETE FROM procedure_negative_evidence WHERE procedure_revision_id IN (`+ph+`)`, revArgs...); err != nil {
				return nil, err
			}
		}
	case "core_membership":
		if err := execSQL(conn, `DELETE FROM core_memberships WHERE core_membership_id = ?`, req.TargetID); err != nil {
			return nil, err
		}
	}

	// Delete proposals targeting this object + their audits.
	propConds := []string{`(target_kind = ? AND target_id = ?)`}
	propArgs := []any{req.TargetKind, req.TargetID}
	if len(revs) > 0 {
		propConds = append(propConds, `base_revision_id IN (`+placeholders(len(revs))+`)`)
		propArgs = append(propArgs, stringsToAny(revs)...)
	}
	propWhere := strings.Join(propConds, ` OR `)
	delPropIDs, err := queryStringColumn(conn, `SELECT DISTINCT proposal_id FROM proposals WHERE `+propWhere, propArgs...)
	if err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM proposals WHERE `+propWhere, propArgs...); err != nil {
		return nil, err
	}
	if len(delPropIDs) > 0 {
		if err := execSQL(conn, `DELETE FROM proposal_audits WHERE proposal_id IN (`+placeholders(len(delPropIDs))+`)`, stringsToAny(delPropIDs)...); err != nil {
			return nil, err
		}
	}

	// Delete owned support_contracts whose successor_ref IS this target or its revisions.
	if err := execSQL(conn, `DELETE FROM support_contracts WHERE successor_ref IN (`+placeholders(len(allTargetIDs))+`)`, stringsToAny(allTargetIDs)...); err != nil {
		return nil, err
	}

	// Delete recall_triggers and recall_needs referencing target revisions.
	if len(allTargetIDs) > 0 {
		if err := execSQL(conn, `DELETE FROM recall_triggers WHERE source_revision_id IN (`+placeholders(len(allTargetIDs))+`)`, stringsToAny(allTargetIDs)...); err != nil {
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
		if len(delNeedIDs) > 0 {
			ph := placeholders(len(delNeedIDs))
			nArgs := stringsToAny(delNeedIDs)
			if err := execSQL(conn, `DELETE FROM recall_ledger_events WHERE recall_need_id IN (`+ph+`)`, nArgs...); err != nil {
				return nil, err
			}
			if err := execSQL(conn, `DELETE FROM recall_needs WHERE recall_need_id IN (`+ph+`)`, nArgs...); err != nil {
				return nil, err
			}
		}
	}

	// Delete vitality & negative pairs for target.
	if req.TargetKind == "atom" || req.TargetKind == "procedure" {
		if err := execSQL(conn, `DELETE FROM memory_vitality WHERE object_kind = ? AND object_id = ?`, req.TargetKind, req.TargetID); err != nil {
			return nil, err
		}
	}
	if err := execSQL(conn, `DELETE FROM deep_dream_negative_pairs WHERE left_id = ? OR right_id = ?`, req.TargetID, req.TargetID); err != nil {
		return nil, err
	}

	// Delete relations touching target or any of its revisions.
	if len(allTargetIDs) > 0 {
		ph := placeholders(len(allTargetIDs))
		rArgs := append(stringsToAny(allTargetIDs), stringsToAny(allTargetIDs)...)
		if err := execSQL(conn, `DELETE FROM relations WHERE source_id IN (`+ph+`) OR target_id IN (`+ph+`)`, rArgs...); err != nil {
			return nil, err
		}
	}

	// Delete search_fts & search_docs -> ON DELETE CASCADE automatically erases search_vectors!
	ph := placeholders(len(allTargetIDs))
	sdArgs := append(append([]any{req.TargetID}, stringsToAny(allTargetIDs)...), stringsToAny(allTargetIDs)...)
	deletedDocs, err := deleteSearchDocsConnWhere(conn,
		`source_ref = ? OR doc_id IN (`+ph+`) OR candidate_id IN (`+ph+`)`,
		sdArgs,
	)
	if err != nil {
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

	// Gather full transitive closure IDs for this repository.
	worktreeIDs, err := queryStringColumn(conn, `SELECT DISTINCT worktree_id FROM worktrees WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	sessionIDs, err := queryStringColumn(conn, `SELECT DISTINCT session_id FROM sessions WHERE resolved_repository_id = ? OR prospective_repository_id = ?`, repoID, repoID)
	if err != nil {
		return nil, err
	}
	sourceInstanceIDs, err := queryStringColumn(conn, `SELECT DISTINCT source_instance_id FROM sessions WHERE (resolved_repository_id = ? OR prospective_repository_id = ?) AND source_instance_id IS NOT NULL`, repoID, repoID)
	if err != nil {
		return nil, err
	}
	srcInstFromRecs, err := queryStringColumn(conn, `SELECT DISTINCT source_instance_id FROM source_records WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	sourceInstanceIDs = uniqueStrings(append(sourceInstanceIDs, srcInstFromRecs...))

	episodeIDs, err := queryStringColumn(conn, `SELECT DISTINCT episode_id FROM work_episodes WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	episodeRevIDs, err := queryStringColumn(conn, `SELECT revision_id FROM work_episodes WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	attemptIDs, err := queryStringColumn(conn, `SELECT DISTINCT attempt_id FROM work_attempts WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	taskIDs, err := queryStringColumn(conn, `
		SELECT DISTINCT task_id FROM workstreams WHERE repository_id = ?
		UNION SELECT DISTINCT task_id FROM work_episodes WHERE repository_id = ?
		UNION SELECT DISTINCT task_id FROM atoms WHERE repository_id = ? AND task_id IS NOT NULL
	`, repoID, repoID, repoID)
	if err != nil {
		return nil, err
	}
	atomIDs, err := queryStringColumn(conn, `SELECT DISTINCT atom_id FROM atoms WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	atomRevIDs, err := queryStringColumn(conn, `SELECT revision_id FROM atoms WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	procIDs, err := queryStringColumn(conn, `SELECT DISTINCT procedure_id FROM procedures WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	procRevIDs, err := queryStringColumn(conn, `SELECT revision_id FROM procedures WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	propIDs, err := queryStringColumn(conn, `SELECT DISTINCT proposal_id FROM proposals WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}
	needIDs, err := queryStringColumn(conn, `SELECT recall_need_id FROM recall_needs WHERE repository_id = ?`, repoID)
	if err != nil {
		return nil, err
	}

	// Stage 3: physical_deleting
	if err := execSQL(conn, `UPDATE scope_purges SET stage = 'physical_deleting', next_ordinal = 1, updated_seq = ? WHERE repository_id = ?`, seq, repoID); err != nil {
		return nil, err
	}

	// Delete repository & worktree tables.
	if err := execSQL(conn, `DELETE FROM repositories WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM worktrees WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM worktree_snapshots WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if len(worktreeIDs) > 0 {
		ph := placeholders(len(worktreeIDs))
		wArgs := append(stringsToAny(worktreeIDs), stringsToAny(worktreeIDs)...)
		if err := execSQL(conn, `DELETE FROM worktree_transitions WHERE from_worktree_id IN (`+ph+`) OR to_worktree_id IN (`+ph+`)`, wArgs...); err != nil {
			return nil, err
		}
	}
	if err := execSQL(conn, `DELETE FROM capability_inventories WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}

	// Delete sessions, watermarks, source_records, capture_gaps.
	if err := execSQL(conn, `DELETE FROM sessions WHERE resolved_repository_id = ? OR prospective_repository_id = ?`, repoID, repoID); err != nil {
		return nil, err
	}
	if len(sourceInstanceIDs) > 0 {
		ph := placeholders(len(sourceInstanceIDs))
		sArgs := stringsToAny(sourceInstanceIDs)
		if err := execSQL(conn, `DELETE FROM source_watermarks WHERE source_instance_id IN (`+ph+`)`, sArgs...); err != nil {
			return nil, err
		}
		if err := execSQL(conn, `DELETE FROM capture_gaps WHERE source_instance_id IN (`+ph+`)`, sArgs...); err != nil {
			return nil, err
		}
	}
	if len(sessionIDs) > 0 {
		ph := placeholders(len(sessionIDs))
		if err := execSQL(conn, `DELETE FROM capture_gaps WHERE session_ref IN (`+ph+`)`, stringsToAny(sessionIDs)...); err != nil {
			return nil, err
		}
	}
	if err := execSQL(conn, `DELETE FROM source_records WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}

	// Delete work layer tables.
	if err := execSQL(conn, `DELETE FROM workstreams WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM work_episodes WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if len(episodeIDs) > 0 {
		ph := placeholders(len(episodeIDs))
		if err := execSQL(conn, `DELETE FROM episode_sessions WHERE episode_id IN (`+ph+`)`, stringsToAny(episodeIDs)...); err != nil {
			return nil, err
		}
		if err := execSQL(conn, `DELETE FROM derivation_runs WHERE episode_id IN (`+ph+`)`, stringsToAny(episodeIDs)...); err != nil {
			return nil, err
		}
	}
	if len(episodeRevIDs) > 0 {
		ph := placeholders(len(episodeRevIDs))
		if err := execSQL(conn, `DELETE FROM work_checkpoints WHERE episode_revision_id IN (`+ph+`)`, stringsToAny(episodeRevIDs)...); err != nil {
			return nil, err
		}
	}
	if err := execSQL(conn, `DELETE FROM work_attempts WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if len(attemptIDs) > 0 {
		ph := placeholders(len(attemptIDs))
		if err := execSQL(conn, `DELETE FROM result_evidence WHERE attempt_id IN (`+ph+`)`, stringsToAny(attemptIDs)...); err != nil {
			return nil, err
		}
	}
	if err := execSQL(conn, `DELETE FROM work_artifacts WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM work_bindings WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM recovery_bundles WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	// Delete tasks that have no surviving workstreams/episodes in other repositories.
	for _, tid := range taskIDs {
		remWS, err := querySingleInt64(conn, `SELECT COUNT(*) FROM workstreams WHERE task_id = ?`, tid)
		if err != nil {
			return nil, err
		}
		remEP, err := querySingleInt64(conn, `SELECT COUNT(*) FROM work_episodes WHERE task_id = ?`, tid)
		if err != nil {
			return nil, err
		}
		if remWS == 0 && remEP == 0 {
			if err := execSQL(conn, `DELETE FROM tasks WHERE task_id = ?`, tid); err != nil {
				return nil, err
			}
		}
	}

	// Delete semantic memories, digests, procedures, proposals, core_memberships, recall.
	if err := execSQL(conn, `DELETE FROM semantic_digests WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM atoms WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM procedures WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if len(procRevIDs) > 0 {
		ph := placeholders(len(procRevIDs))
		pArgs := stringsToAny(procRevIDs)
		if err := execSQL(conn, `DELETE FROM procedure_state_events WHERE procedure_revision_id IN (`+ph+`)`, pArgs...); err != nil {
			return nil, err
		}
		if err := execSQL(conn, `DELETE FROM procedure_usages WHERE procedure_revision_id IN (`+ph+`)`, pArgs...); err != nil {
			return nil, err
		}
		if err := execSQL(conn, `DELETE FROM procedure_negative_evidence WHERE procedure_revision_id IN (`+ph+`)`, pArgs...); err != nil {
			return nil, err
		}
	}
	if err := execSQL(conn, `DELETE FROM procedure_usages WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM procedure_negative_evidence WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM proposals WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM core_memberships WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM recall_triggers WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if err := execSQL(conn, `DELETE FROM recall_needs WHERE repository_id = ?`, repoID); err != nil {
		return nil, err
	}
	if len(needIDs) > 0 {
		ph := placeholders(len(needIDs))
		if err := execSQL(conn, `DELETE FROM recall_ledger_events WHERE recall_need_id IN (`+ph+`)`, stringsToAny(needIDs)...); err != nil {
			return nil, err
		}
	}

	// Clean vitality, proposal_audits, negative pairs, relations.
	if len(atomIDs) > 0 {
		ph := placeholders(len(atomIDs))
		aArgs := stringsToAny(atomIDs)
		if err := execSQL(conn, `DELETE FROM memory_vitality WHERE object_kind = 'atom' AND object_id IN (`+ph+`)`, aArgs...); err != nil {
			return nil, err
		}
		if err := execSQL(conn, `DELETE FROM deep_dream_negative_pairs WHERE left_id IN (`+ph+`) OR right_id IN (`+ph+`)`, append(aArgs, aArgs...)...); err != nil {
			return nil, err
		}
	}
	if len(procIDs) > 0 {
		ph := placeholders(len(procIDs))
		pArgs := stringsToAny(procIDs)
		if err := execSQL(conn, `DELETE FROM memory_vitality WHERE object_kind = 'procedure' AND object_id IN (`+ph+`)`, pArgs...); err != nil {
			return nil, err
		}
		if err := execSQL(conn, `DELETE FROM deep_dream_negative_pairs WHERE left_id IN (`+ph+`) OR right_id IN (`+ph+`)`, append(pArgs, pArgs...)...); err != nil {
			return nil, err
		}
	}
	if len(propIDs) > 0 {
		ph := placeholders(len(propIDs))
		if err := execSQL(conn, `DELETE FROM proposal_audits WHERE proposal_id IN (`+ph+`)`, stringsToAny(propIDs)...); err != nil {
			return nil, err
		}
	}

	allClosedIDs := uniqueStrings(concatSlices(
		[]string{repoID}, worktreeIDs, episodeIDs, episodeRevIDs, attemptIDs, atomIDs, atomRevIDs, procIDs, procRevIDs,
	))
	for start := 0; start < len(allClosedIDs); start += 256 {
		end := min(start+256, len(allClosedIDs))
		chunk := allClosedIDs[start:end]
		ph := placeholders(len(chunk))
		cArgs := append(stringsToAny(chunk), stringsToAny(chunk)...)
		if err := execSQL(conn, `DELETE FROM relations WHERE source_id IN (`+ph+`) OR target_id IN (`+ph+`)`, cArgs...); err != nil {
			return nil, err
		}
	}

	// Delete search_fts + search_docs for repository -> ON DELETE CASCADE wipes search_vectors!
	deletedDocs, err := deleteSearchDocsConnWhere(conn, `repository_id = ?`, []any{repoID})
	if err != nil {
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
		out = append(out, stmt.ColumnText(0))
	}
	return out, stmt.Err()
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
