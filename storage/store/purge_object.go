package store

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"evertrace/core/model"
	"evertrace/storage/sqlite"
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
		   AND (source_ref = ? OR doc_id IN (`+sqlite.Placeholders(len(allTargetIDs))+`) OR candidate_id IN (`+sqlite.Placeholders(len(allTargetIDs))+`))`,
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
			   AND rel.source_id IN (`+sqlite.Placeholders(len(allTargetIDs))+`)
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
					WHERE atom_revision_id IN (`+sqlite.Placeholders(len(chunk))+`)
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
		propConds = append(propConds, `base_revision_id IN (`+sqlite.Placeholders(len(revs))+`)`)
		propArgs = append(propArgs, stringsToAny(revs)...)
	}
	if len(delCoreIDs) > 0 {
		ph := sqlite.Placeholders(len(delCoreIDs))
		propConds = append(propConds, `(target_kind = 'core_membership' AND target_id IN (`+ph+`))`)
		propArgs = append(propArgs, stringsToAny(delCoreIDs)...)
	}
	if len(delCoreRevIDs) > 0 {
		propConds = append(propConds, `base_revision_id IN (`+sqlite.Placeholders(len(delCoreRevIDs))+`)`)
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

	ownedSuccessors := uniqueStrings(concatSlices(allTargetIDs, delCoreIDs, delCoreRevIDs))
	delOwnedContractIDs, err := deleteOwnedSupportContracts(conn, ownedSuccessors, delCoreSCRefs)
	if err != nil {
		return nil, err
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

	if err := deleteRelationsByIDs(conn, allDeletedForgetIDs); err != nil {
		return nil, err
	}

	deletedDocs, err := deleteSearchDocsByIDs(conn, allDeletedForgetIDs)
	if err != nil {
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
	ph := sqlite.Placeholders(len(allTargetIDs))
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

// ForgetSuppressionImpact summarizes exclusive vs shared suppression hashes for a forget preview (shared GOV-B1 helper).
type ForgetSuppressionImpact struct {
	ExclusiveHashes []string
	SharedHashes    []string
}

func AnalyzeForgetSuppressionImpact(r Reader, targetID string, allTargetIDs, refHashes []string) (ForgetSuppressionImpact, error) {
	var out ForgetSuppressionImpact
	if r == nil || len(refHashes) == 0 {
		return out, nil
	}
	for _, h := range uniqueStrings(refHashes) {
		shared, err := isSuppressionHashSharedWithSurvivor(r.Conn(), h, targetID, allTargetIDs)
		if err != nil {
			return out, err
		}
		if shared {
			out.SharedHashes = append(out.SharedHashes, h)
		} else {
			out.ExclusiveHashes = append(out.ExclusiveHashes, h)
		}
	}
	return out, nil
}

// DownstreamSupportImpact summarizes support contracts and global procedures impacted by forgetting an object (shared GOV-B1 helper).
type DownstreamSupportImpact struct {
	ContractIDs  []string
	ProcedureIDs []string
}

type downstreamProcRow struct {
	revID, procID, prevState string
}

func findDownstreamContractsAndProcs(conn *sqlite3.Conn, allTargetIDs []string) (map[string]string, []downstreamProcRow, error) {
	contractSet := make(map[string]string)
	if len(allTargetIDs) == 0 {
		return contractSet, nil, nil
	}
	ph := sqlite.Placeholders(len(allTargetIDs))
	rArgs := append(append(stringsToAny(allTargetIDs), stringsToAny(allTargetIDs)...), stringsToAny(allTargetIDs)...)
	if err := sqlite.ForEach(conn, `
		SELECT sc.support_contract_revision_id, sc.successor_ref
		FROM support_contracts sc
		JOIN relations rel ON (rel.source_id = sc.support_contract_revision_id OR rel.target_id = sc.support_contract_revision_id)
		WHERE (rel.target_id IN (`+ph+`) OR rel.source_id IN (`+ph+`))
		  AND sc.successor_ref NOT IN (`+ph+`)`, func(stmt *sqlite3.Stmt) error {
		contractSet[stmt.ColumnText(0)] = stmt.ColumnText(1)
		return nil
	}, rArgs...); err != nil {
		return nil, nil, err
	}

	jsonConds := make([]string, len(allTargetIDs))
	jsonArgs := make([]any, 0, len(allTargetIDs)*2)
	for i, id := range allTargetIDs {
		jsonConds[i] = `instr(contract_json, ?) > 0`
		jsonArgs = append(jsonArgs, id)
	}
	jsonArgs = append(jsonArgs, stringsToAny(allTargetIDs)...)
	if err := sqlite.ForEach(conn, `
		SELECT support_contract_revision_id, successor_ref
		FROM support_contracts
		WHERE (`+strings.Join(jsonConds, ` OR `)+`)
		  AND successor_ref NOT IN (`+ph+`)`, func(stmt *sqlite3.Stmt) error {
		contractSet[stmt.ColumnText(0)] = stmt.ColumnText(1)
		return nil
	}, jsonArgs...); err != nil {
		return nil, nil, err
	}

	depSuccessors := make(map[string]struct{}, len(contractSet))
	for _, succ := range contractSet {
		depSuccessors[succ] = struct{}{}
	}
	if len(depSuccessors) == 0 {
		return contractSet, nil, nil
	}
	succList := sortedKeys(depSuccessors)
	sph := sqlite.Placeholders(len(succList))
	pArgs := append(stringsToAny(succList), stringsToAny(succList)...)
	procs, err := sqlite.QueryAll(conn, `
		SELECT revision_id, procedure_id, publication_state
		FROM procedures
		WHERE scope_kind = 'global'
		  AND is_current = 1
		  AND publication_state IN ('active_probationary', 'active_stable')
		  AND (revision_id IN (`+sph+`) OR procedure_id IN (`+sph+`))
		ORDER BY revision_id ASC`, func(stmt *sqlite3.Stmt) (downstreamProcRow, error) {
		return downstreamProcRow{stmt.ColumnText(0), stmt.ColumnText(1), stmt.ColumnText(2)}, nil
	}, pArgs...)
	return contractSet, procs, err
}

func FindDownstreamSupportImpact(r Reader, allTargetIDs []string) (DownstreamSupportImpact, error) {
	if r == nil || len(allTargetIDs) == 0 {
		return DownstreamSupportImpact{}, nil
	}
	contracts, procs, err := findDownstreamContractsAndProcs(r.Conn(), allTargetIDs)
	if err != nil {
		return DownstreamSupportImpact{}, err
	}
	out := DownstreamSupportImpact{ContractIDs: sortedKeys(contracts)}
	for _, pr := range procs {
		out.ProcedureIDs = append(out.ProcedureIDs, pr.procID)
	}
	return out, nil
}

func applyForgetDownstreamCascades(
	conn *sqlite3.Conn,
	seq int64,
	recordedAtUS int64,
	targetID string,
	allTargetIDs []string,
) (cascadedContracts []string, cascadedProcs []string, err error) {
	contractSet, toHold, err := findDownstreamContractsAndProcs(conn, allTargetIDs)
	if err != nil {
		return nil, nil, err
	}
	for _, contractID := range sortedKeys(contractSet) {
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
	}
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
		evUUID, err := uuid.NewV7()
		if err != nil {
			return nil, nil, err
		}
		fromS, resumeS := pr.prevState, pr.prevState
		if err := (&Tx{ReadTx: &ReadTx{conn: conn}, seq: seq}).UpsertProcedureStateEvent(ProcedureStateEvent{
			StateEventID:        "pstate:" + evUUID.String(),
			ProcedureRevisionID: pr.revID,
			FromState:           &fromS,
			ToState:             "review_hold",
			Reason:              "support_pending",
			ResumeState:         &resumeS,
			IsCurrent:           true,
			CreatedAtUS:         recordedAtUS,
			UpdatedSeq:          seq,
			PayloadJSON:         fmt.Sprintf(`{"reason":"support_pending","forgotten_target_id":%q}`, targetID),
		}); err != nil {
			return nil, nil, err
		}
		cascadedProcs = append(cascadedProcs, pr.procID)
	}
	return cascadedContracts, cascadedProcs, nil
}
