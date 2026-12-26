package store

import (
	"context"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/ncruces/go-sqlite3"
)

type PurgeRepositoryRequest struct {
	RepositoryID       string
	RepositoryRevision int64
	PurgeJobID         string
	RecordedAtUS       int64
	PayloadJSON        string
}

type PurgeRepositoryResult struct {
	RepositoryID       string
	DeletionGeneration int64
	PurgeJobID         string
	Stage              string
	DeletedSearchDocs  int
	RevokedJobs        int
}

func (s *Store) PurgeRepository(ctx context.Context, req PurgeRepositoryRequest) (*PurgeRepositoryResult, error) {
	var res *PurgeRepositoryResult
	err := s.WithWriteTx(ctx, func(tx *Tx) error {
		var txErr error
		res, txErr = tx.PurgeRepository(req)
		return txErr
	})
	return res, err
}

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

	if err := execSQL(conn, `UPDATE scope_purges SET stage = 'projection_closed', updated_seq = ? WHERE repository_id = ?`, seq, repoID); err != nil {
		return nil, err
	}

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

	scopeTaskIDs, err := collectTaskIDsByScopeMemberships(conn, repoID, worktreeSet)
	if err != nil {
		return nil, err
	}
	candidateTaskIDs = append(candidateTaskIDs, scopeTaskIDs...)

	if err := execSQL(conn, `
		UPDATE scope_purges
		SET stage = 'physical_deleting', next_ordinal = 1, updated_seq = ?
		WHERE repository_id = ?
	`, seq, repoID); err != nil {
		return nil, err
	}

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

	if err := deleteByIn(conn, "sessions", "source_key", sessionKeys); err != nil {
		return nil, err
	}
	purgedOnlySessionIDs, err := filterAbsentIDs(conn, "sessions", "session_id", sessionIDs)
	if err != nil {
		return nil, err
	}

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
