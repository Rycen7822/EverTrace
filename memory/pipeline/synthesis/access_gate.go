package synthesis

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"

	"evertrace/core/model"
	"evertrace/storage/sqlite"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

func episodeAccessBlockedInDB(r store.Reader, ep model.WorkEpisode) (bool, error) {
	if r == nil || r.Conn() == nil {
		return true, ErrInvalidInput
	}
	conn := r.Conn()

	repoSet := make(map[string]struct{}, 4)
	wtSet := make(map[string]struct{}, 4)
	taskSet := make(map[string]struct{}, 2)
	wsSet := make(map[string]struct{}, 2)
	sessionSet := make(map[string]struct{}, len(ep.SessionIDs)+2)
	obsRefSet := make(map[string]struct{}, len(ep.SourceObservationRefs)*2)
	suppHashSet := make(map[string]struct{}, len(ep.SourceObservationRefs)*2)

	if ep.RepositoryInstanceID != nil && *ep.RepositoryInstanceID != "" {
		repoSet[ep.RepositoryInstanceID.String()] = struct{}{}
	}
	if ep.WorktreeInstanceID != nil && *ep.WorktreeInstanceID != "" {
		wtSet[ep.WorktreeInstanceID.String()] = struct{}{}
	}
	if ep.TaskID != "" {
		taskSet[ep.TaskID.String()] = struct{}{}
	}
	if ep.WorkstreamID != "" {
		wsSet[ep.WorkstreamID.String()] = struct{}{}
	}
	for _, sid := range ep.SessionIDs {
		addNonEmpty(sessionSet, sid)
	}

	epIDStr := ep.EpisodeID.String()
	revIDStr := ep.RevisionID.String()
	if epIDStr != "" || revIDStr != "" {
		if err := collectEpisodeRowScope(
			conn, epIDStr, revIDStr, repoSet, wtSet, taskSet, wsSet, sessionSet,
		); err != nil {
			return true, err
		}
	}

	obsIDs := make([]string, 0, len(ep.SourceObservationRefs))
	for _, id := range ep.SourceObservationRefs {
		s := id.String()
		if s == "" {
			continue
		}
		obsIDs = append(obsIDs, s)
		obsRefSet[s] = struct{}{}
		suppHashSet[obsSuppressionRefHash(s)] = struct{}{}
	}
	slices.Sort(obsIDs)
	obsIDs = slices.Compact(obsIDs)

	initialSess := slices.Sorted(maps.Keys(sessionSet))
	srcScope, err := store.InspectSourceRefsScope(r, obsIDs, store.SourceRefsScopeOpts{
		ExtraSessionIDs:        initialSess,
		ExtraSourceInstanceIDs: initialSess,
	})
	if err != nil {
		return true, fmt.Errorf("%w: inspect source refs scope: %v", ErrStore, err)
	}
	if srcScope.Blocked {
		return true, nil
	}
	for _, id := range srcScope.Repos {
		addNonEmpty(repoSet, id)
	}
	for _, id := range srcScope.Worktrees {
		addNonEmpty(wtSet, id)
	}
	for _, id := range srcScope.Tasks {
		addNonEmpty(taskSet, id)
	}
	for _, h := range srcScope.SuppressionHashes {
		addNonEmpty(suppHashSet, h)
	}
	instSeen := make(map[string]struct{}, len(srcScope.SourceInstanceIDs))
	for _, id := range srcScope.SourceInstanceIDs {
		instSeen[id] = struct{}{}
	}
	var extraSessKeys []string
	for _, sid := range srcScope.SessionIDs {
		if _, seen := instSeen[sid]; !seen {
			extraSessKeys = append(extraSessKeys, sid)
		}
	}
	if len(extraSessKeys) > 0 {
		extraScope, err := store.InspectSourceRefsScope(r, nil, store.SourceRefsScopeOpts{
			ExtraSourceInstanceIDs: extraSessKeys,
		})
		if err != nil {
			return true, fmt.Errorf("%w: inspect extra session keys: %v", ErrStore, err)
		}
		if extraScope.Blocked {
			return true, nil
		}
		for _, id := range extraScope.Repos {
			addNonEmpty(repoSet, id)
		}
		for _, id := range extraScope.Worktrees {
			addNonEmpty(wtSet, id)
		}
	}

	if len(obsIDs) > 0 {
		if err := collectReceiptAndSearchDocSuppression(conn, obsIDs, obsRefSet, suppHashSet); err != nil {
			return true, err
		}
	}

	taskIDs := slices.Sorted(maps.Keys(taskSet))
	if len(taskIDs) > 0 {
		closures, err := store.ResolveTaskScopeClosures(r.Context(), r, taskIDs)
		if err != nil {
			return true, fmt.Errorf("%w: resolve task scope closures: %v", ErrStore, err)
		}
		for _, cl := range closures {
			for _, id := range cl.Repos {
				addNonEmpty(repoSet, id)
			}
			for _, id := range cl.Worktrees {
				addNonEmpty(wtSet, id)
			}
		}
	}
	if err := collectWorkstreamAndEpisodeClosure(
		conn, epIDStr, taskIDs, slices.Sorted(maps.Keys(wsSet)), repoSet, wtSet,
	); err != nil {
		return true, err
	}

	if len(wtSet) > 0 {
		wtRepos, err := store.ResolveWorktreeReposBatch(r.Context(), r, slices.Sorted(maps.Keys(wtSet)))
		if err != nil {
			return true, fmt.Errorf("%w: resolve worktrees repos: %v", ErrStore, err)
		}
		for _, repos := range wtRepos {
			for _, id := range repos {
				addNonEmpty(repoSet, id)
			}
		}
	}

	repoBlocked, err := store.AnyRepositoryBlocked(r, slices.Sorted(maps.Keys(repoSet)))
	if err != nil {
		return true, fmt.Errorf("%w: check repositories blocked: %v", ErrStore, err)
	}
	if repoBlocked {
		return true, nil
	}

	return anyObservationOrEpisodeSuppressedInDB(conn, epIDStr, revIDStr, obsRefSet, suppHashSet)
}

func collectEpisodeRowScope(
	conn *sqlite3.Conn,
	epIDStr, revIDStr string,
	repoSet, wtSet, taskSet, wsSet, sessionSet map[string]struct{},
) error {
	if err := sqlite.ForEach(conn, `
		SELECT repository_id, worktree_id, task_id, workstream_id
		FROM work_episodes
		WHERE episode_id = ? OR revision_id = ?
	`, func(stmt *sqlite3.Stmt) error {
		if v := sqlite.ScanNullText(stmt, 0); v != nil {
			addNonEmpty(repoSet, *v)
		}
		if v := sqlite.ScanNullText(stmt, 1); v != nil {
			addNonEmpty(wtSet, *v)
		}
		if v := sqlite.ScanNullText(stmt, 2); v != nil {
			addNonEmpty(taskSet, *v)
		}
		if v := sqlite.ScanNullText(stmt, 3); v != nil {
			addNonEmpty(wsSet, *v)
		}
		return nil
	}, epIDStr, revIDStr); err != nil {
		return fmt.Errorf("%w: query episode scope: %v", ErrStore, err)
	}
	if epIDStr == "" {
		return nil
	}
	if err := sqlite.ForEach(conn, `SELECT session_id FROM episode_sessions WHERE episode_id = ?`,
		func(stmt *sqlite3.Stmt) error {
			addNonEmpty(sessionSet, stmt.ColumnText(0))
			return nil
		}, epIDStr); err != nil {
		return fmt.Errorf("%w: query episode_sessions: %v", ErrStore, err)
	}
	return nil
}

func collectReceiptAndSearchDocSuppression(
	conn *sqlite3.Conn,
	obsIDs []string,
	obsRefSet, suppHashSet map[string]struct{},
) error {
	for start := 0; start < len(obsIDs); start += AdmissionChunkSize {
		chunk := obsIDs[start:min(start+AdmissionChunkSize, len(obsIDs))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		q := `SELECT source_receipt_id FROM source_records WHERE source_observation_id IN (` +
			sqlite.Placeholders(len(chunk)) + `)`
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			addNonEmpty(obsRefSet, stmt.ColumnText(0))
			return nil
		}, args...); err != nil {
			return fmt.Errorf("%w: query source_records receipts: %v", ErrStore, err)
		}
	}

	refs := slices.Sorted(maps.Keys(obsRefSet))
	for start := 0; start < len(refs); start += AdmissionChunkSize {
		chunk := refs[start:min(start+AdmissionChunkSize, len(refs))]
		ph := sqlite.Placeholders(len(chunk))
		args := make([]any, 0, len(chunk)*3)
		for range 3 {
			for _, id := range chunk {
				args = append(args, id)
			}
		}
		q := `SELECT DISTINCT suppression_ref_hash FROM search_docs
			WHERE suppression_ref_hash IS NOT NULL
			  AND (doc_id IN (` + ph + `) OR source_ref IN (` + ph + `) OR candidate_id IN (` + ph + `))`
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			addNonEmpty(suppHashSet, stmt.ColumnText(0))
			return nil
		}, args...); err != nil {
			return fmt.Errorf("%w: query search_docs suppression: %v", ErrStore, err)
		}
	}
	return nil
}

func collectWorkstreamAndEpisodeClosure(
	conn *sqlite3.Conn,
	epIDStr string,
	taskIDs, wsIDs []string,
	repoSet, wtSet map[string]struct{},
) error {
	for start := 0; start < len(taskIDs); start += AdmissionChunkSize {
		chunk := taskIDs[start:min(start+AdmissionChunkSize, len(taskIDs))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		q := `SELECT payload_json FROM workstreams WHERE task_id IN (` + sqlite.Placeholders(len(chunk)) + `)`
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			extractWorkstreamPayloadScope(stmt.ColumnText(0), repoSet, wtSet)
			return nil
		}, args...); err != nil {
			return fmt.Errorf("%w: query workstreams payload scope: %v", ErrStore, err)
		}
	}

	for start := 0; start < len(wsIDs); start += AdmissionChunkSize {
		chunk := wsIDs[start:min(start+AdmissionChunkSize, len(wsIDs))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		q := `SELECT repository_id, worktree_id, payload_json FROM workstreams WHERE workstream_id IN (` +
			sqlite.Placeholders(len(chunk)) + `)`
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			if v := sqlite.ScanNullText(stmt, 0); v != nil {
				addNonEmpty(repoSet, *v)
			}
			if v := sqlite.ScanNullText(stmt, 1); v != nil {
				addNonEmpty(wtSet, *v)
			}
			extractWorkstreamPayloadScope(stmt.ColumnText(2), repoSet, wtSet)
			return nil
		}, args...); err != nil {
			return fmt.Errorf("%w: query workstream_id scope: %v", ErrStore, err)
		}
	}

	if epIDStr != "" {
		if err := sqlite.ForEach(conn, `
			SELECT repository_id, worktree_id FROM work_attempts WHERE episode_id = ?
			UNION
			SELECT repository_id, worktree_id FROM work_bindings WHERE episode_id = ?
		`, func(stmt *sqlite3.Stmt) error {
			if v := sqlite.ScanNullText(stmt, 0); v != nil {
				addNonEmpty(repoSet, *v)
			}
			if v := sqlite.ScanNullText(stmt, 1); v != nil {
				addNonEmpty(wtSet, *v)
			}
			return nil
		}, epIDStr, epIDStr); err != nil {
			return fmt.Errorf("%w: query episode work closure: %v", ErrStore, err)
		}
	}
	return nil
}

func extractWorkstreamPayloadScope(raw string, repoSet, wtSet map[string]struct{}) {
	if raw == "" {
		return
	}
	var wp struct {
		RepositoryInstanceID     *string  `json:"repository_instance_id"`
		ActiveWorktreeInstanceID *string  `json:"active_worktree_instance_id"`
		WorktreeInstanceIDs      []string `json:"worktree_instance_ids"`
	}
	if json.Unmarshal([]byte(raw), &wp) != nil {
		return
	}
	if wp.RepositoryInstanceID != nil {
		addNonEmpty(repoSet, *wp.RepositoryInstanceID)
	}
	if wp.ActiveWorktreeInstanceID != nil {
		addNonEmpty(wtSet, *wp.ActiveWorktreeInstanceID)
	}
	for _, w := range wp.WorktreeInstanceIDs {
		addNonEmpty(wtSet, w)
	}
}

func anyObservationOrEpisodeSuppressedInDB(
	conn *sqlite3.Conn,
	epIDStr, revIDStr string,
	obsRefSet, suppHashSet map[string]struct{},
) (bool, error) {
	allSuppSet := make(map[string]struct{}, len(suppHashSet)+len(obsRefSet))
	for h := range suppHashSet {
		allSuppSet[h] = struct{}{}
	}
	obsAndEpSet := make(map[string]struct{}, len(obsRefSet)+2)
	for ref := range obsRefSet {
		allSuppSet[ref] = struct{}{}
		obsAndEpSet[ref] = struct{}{}
	}
	addNonEmpty(obsAndEpSet, epIDStr)
	addNonEmpty(obsAndEpSet, revIDStr)

	checkHashCol := func(col string, keys []string) (bool, error) {
		for start := 0; start < len(keys); start += AdmissionChunkSize {
			chunk := keys[start:min(start+AdmissionChunkSize, len(keys))]
			args := make([]any, len(chunk))
			for i, k := range chunk {
				args[i] = k
			}
			q := `SELECT EXISTS (SELECT 1 FROM suppression_hashes WHERE ` + col +
				` IN (` + sqlite.Placeholders(len(chunk)) + `))`
			n, err := sqlite.QuerySingleInt64(conn, q, args...)
			if err != nil {
				return true, fmt.Errorf("%w: query suppression_hashes %s: %v", ErrStore, col, err)
			}
			if n != 0 {
				return true, nil
			}
		}
		return false, nil
	}
	if hit, err := checkHashCol("ref_hash", slices.Sorted(maps.Keys(allSuppSet))); err != nil || hit {
		return hit, err
	}
	if hit, err := checkHashCol("target_id", slices.Sorted(maps.Keys(obsAndEpSet))); err != nil || hit {
		return hit, err
	}

	if len(allSuppSet) == 0 && len(obsAndEpSet) == 0 {
		return false, nil
	}
	suppressed := false
	if err := sqlite.ForEach(conn, `SELECT target_id, exact_revision_ids_json, payload_json FROM object_deletions`,
		func(stmt *sqlite3.Stmt) error {
			if suppressed {
				return nil
			}
			if _, hit := obsAndEpSet[stmt.ColumnText(0)]; hit {
				suppressed = true
				return nil
			}
			if rawRevs := stmt.ColumnText(1); rawRevs != "" {
				var revs []string
				if json.Unmarshal([]byte(rawRevs), &revs) == nil {
					for _, rv := range revs {
						if _, hit := obsAndEpSet[rv]; hit {
							suppressed = true
							return nil
						}
					}
				}
			}
			if rawPayload := stmt.ColumnText(2); rawPayload != "" {
				var lp struct {
					DefaultRetrievalSuppressionRefHashes []string `json:"default_retrieval_suppression_ref_hashes"`
				}
				if json.Unmarshal([]byte(rawPayload), &lp) == nil {
					for _, h := range lp.DefaultRetrievalSuppressionRefHashes {
						if _, hit := allSuppSet[h]; hit {
							suppressed = true
							return nil
						}
					}
				}
			}
			return nil
		}); err != nil {
		return true, fmt.Errorf("%w: query object_deletions: %v", ErrStore, err)
	}
	return suppressed, nil
}

func obsSuppressionRefHash(obsID string) string {
	sum := sha256.Sum256([]byte("evertrace.suppression_ref.v1:" + obsID))
	return hex.EncodeToString(sum[:])
}

func addNonEmpty(dst map[string]struct{}, val string) {
	if val != "" {
		dst[val] = struct{}{}
	}
}

func loadEpisodeByRevision(conn *sqlite3.Conn, revID string) (model.WorkEpisode, bool, bool, error) {
	type res struct {
		ep        model.WorkEpisode
		isCurrent bool
	}
	r, err := sqlite.QueryOne(conn, `SELECT is_current, payload_json FROM work_episodes WHERE revision_id = ?`,
		func(stmt *sqlite3.Stmt) (res, error) {
			var ep model.WorkEpisode
			if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &ep); err != nil {
				return res{}, fmt.Errorf("%w: decode episode payload: %v", ErrStore, err)
			}
			return res{ep: ep, isCurrent: sqlite.ScanBool(stmt, 0)}, nil
		}, revID)
	if err != nil {
		if errors.Is(err, sqlite.ErrNotFound) {
			return model.WorkEpisode{}, false, false, nil
		}
		if errors.Is(err, ErrStore) {
			return model.WorkEpisode{}, false, false, err
		}
		return model.WorkEpisode{}, false, false, fmt.Errorf("%w: query episode revision: %v", ErrStore, err)
	}
	return r.ep, true, r.isCurrent, nil
}

func loadSemanticDigestByID(conn *sqlite3.Conn, digestID string) *model.SemanticDigest {
	d, err := sqlite.QueryOne(conn, `SELECT payload_json FROM semantic_digests WHERE semantic_digest_id = ?`,
		func(stmt *sqlite3.Stmt) (model.SemanticDigest, error) {
			var dig model.SemanticDigest
			if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &dig); err != nil {
				return dig, err
			}
			return dig, nil
		}, digestID)
	if err != nil {
		return nil
	}
	return &d
}

func hasSucceededRunOrDigest(conn *sqlite3.Conn, episodeID string, toWatermark uint64, fingerprint [32]byte) (bool, error) {
	found, err := sqlite.QuerySingleInt64(conn, `
		SELECT EXISTS (
			SELECT 1 FROM derivation_runs
			WHERE status = 'succeeded' AND fingerprint = ?
		)
	`, fingerprint[:])
	if err != nil {
		return false, fmt.Errorf("%w: query derivation_runs fingerprint: %v", ErrStore, err)
	}
	if found != 0 {
		return true, nil
	}

	matched := false
	err = sqlite.ForEach(conn, `
		SELECT payload_json FROM semantic_digests
		WHERE episode_id = ? AND to_watermark = ? AND status IN ('llm_enriched', 'deterministic_only')
	`, func(stmt *sqlite3.Stmt) error {
		if matched {
			return nil
		}
		var d model.SemanticDigest
		if json.Unmarshal([]byte(stmt.ColumnText(0)), &d) == nil && d.JobFingerprint == fingerprint {
			matched = true
		}
		return nil
	}, episodeID, int64(toWatermark))
	if err != nil {
		return false, fmt.Errorf("%w: query semantic_digests fingerprint: %v", ErrStore, err)
	}
	return matched, nil
}

func countEpisodeSucceededRuns(conn *sqlite3.Conn, episodeID string) (int, error) {
	n, err := sqlite.QuerySingleInt64(conn, `
		SELECT COUNT(*) FROM derivation_runs
		WHERE episode_id = ? AND status = 'succeeded'
	`, episodeID)
	if err != nil {
		return 0, fmt.Errorf("%w: count episode runs: %v", ErrStore, err)
	}
	return int(n), nil
}

func synthesisIdempotencyKey(ep model.WorkEpisode) string {
	return fmt.Sprintf("%s:%s:%d:%d", JobKind, ep.RevisionID.String(), ep.SemanticWatermark, ep.SourceWatermark)
}

func isHighSignalEpisode(ep model.WorkEpisode) bool {
	if len(ep.PhaseContract.PrimaryTargets) > 0 || len(ep.OpenLoops) > 0 {
		return true
	}
	switch ep.PhaseContract.PhaseKind {
	case model.PhaseImplement,
		model.PhaseDiagnose,
		model.PhaseVerify,
		model.PhaseDesign,
		model.PhaseRecover,
		model.PhaseDeliver:
		return true
	default:
		return false
	}
}

func satAddU64(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

func satAddU32(a, b uint32) uint32 {
	if math.MaxUint32-a < b {
		return math.MaxUint32
	}
	return a + b
}

func satAddI64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}
