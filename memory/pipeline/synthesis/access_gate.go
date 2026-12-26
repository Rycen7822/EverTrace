package synthesis

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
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
	epIDStr, revIDStr := ep.EpisodeID.String(), ep.RevisionID.String()

	refs, obsIDs, sessSet, wsSet, err := collectEpisodeRefsAndSessions(conn, ep, epIDStr, revIDStr)
	if err != nil {
		return true, err
	}
	cl, err := store.ResolveSourceRefsClosure(r.Context(), r, refs)
	if err != nil {
		return true, fmt.Errorf("%w: resolve episode scope closure: %v", ErrStore, err)
	}
	if cl.Blocked {
		return true, nil
	}

	// Check extra session keys (episode sessions + source_session_ref aliases not matched as source_instance_id)
	// and any workstream JSON payloads attached to tasks discovered via source_records.
	instSeen := make(map[string]struct{}, len(cl.SourceInstanceIDs))
	for _, id := range cl.SourceInstanceIDs {
		instSeen[id] = struct{}{}
	}
	extraInst := slices.Sorted(maps.Keys(sessSet))
	for _, sid := range cl.SessionIDs {
		if _, seen := instSeen[sid]; !seen {
			extraInst = append(extraInst, sid)
		}
	}
	extraRefs := make([]string, 0, 8)
	if len(sessSet) > 0 || len(extraInst) > 0 {
		exScope, err := store.InspectSourceRefsScope(r, nil, store.SourceRefsScopeOpts{
			ExtraSessionIDs:        slices.Sorted(maps.Keys(sessSet)),
			ExtraSourceInstanceIDs: extraInst,
		})
		if err != nil {
			return true, fmt.Errorf("%w: inspect extra session keys: %v", ErrStore, err)
		}
		if exScope.Blocked {
			return true, nil
		}
		extraRefs = append(extraRefs, exScope.Repos...)
		extraRefs = append(extraRefs, exScope.Worktrees...)
	}
	if err := collectWorkstreamPayloadRefs(conn, cl.Tasks, slices.Sorted(maps.Keys(wsSet)), &extraRefs); err != nil {
		return true, err
	}
	if len(extraRefs) > 0 {
		exCl, err := store.ResolveSourceRefsClosure(r.Context(), r, extraRefs)
		if err != nil {
			return true, fmt.Errorf("%w: resolve extra episode refs: %v", ErrStore, err)
		}
		if exCl.Blocked {
			return true, nil
		}
	}

	return anyObservationOrEpisodeSuppressedInDB(conn, epIDStr, revIDStr, obsIDs, cl.SuppressionHashes)
}

func collectEpisodeRefsAndSessions(
	conn *sqlite3.Conn, ep model.WorkEpisode, epIDStr, revIDStr string,
) (refs, obsIDs []string, sessSet, wsSet map[string]struct{}, err error) {
	sessSet = make(map[string]struct{}, len(ep.SessionIDs)+2)
	wsSet = make(map[string]struct{}, 2)
	addRef := func(v string) {
		if v != "" {
			refs = append(refs, v)
		}
	}
	if ep.RepositoryInstanceID != nil {
		addRef(ep.RepositoryInstanceID.String())
	}
	if ep.WorktreeInstanceID != nil {
		addRef(ep.WorktreeInstanceID.String())
	}
	addRef(ep.TaskID.String())
	if ep.WorkstreamID != "" {
		wsSet[ep.WorkstreamID.String()] = struct{}{}
	}
	for _, sid := range ep.SessionIDs {
		if sid != "" {
			sessSet[sid] = struct{}{}
		}
	}
	obsIDs = make([]string, 0, len(ep.SourceObservationRefs))
	for _, id := range ep.SourceObservationRefs {
		if s := id.String(); s != "" {
			obsIDs = append(obsIDs, s)
			refs = append(refs, s)
		}
	}
	slices.Sort(obsIDs)
	obsIDs = slices.Compact(obsIDs)

	if epIDStr != "" || revIDStr != "" {
		if err = sqlite.ForEach(conn, `
			SELECT repository_id, worktree_id, task_id, workstream_id
			FROM work_episodes WHERE episode_id = ? OR revision_id = ?
		`, func(stmt *sqlite3.Stmt) error {
			for _, idx := range []int{0, 1, 2} {
				if v := sqlite.ScanNullText(stmt, idx); v != nil {
					addRef(*v)
				}
			}
			if v := sqlite.ScanNullText(stmt, 3); v != nil && *v != "" {
				wsSet[*v] = struct{}{}
			}
			return nil
		}, epIDStr, revIDStr); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("%w: query episode scope: %v", ErrStore, err)
		}
	}
	if epIDStr != "" {
		if err = sqlite.ForEach(conn, `SELECT session_id FROM episode_sessions WHERE episode_id = ?`,
			func(stmt *sqlite3.Stmt) error {
				if s := stmt.ColumnText(0); s != "" {
					sessSet[s] = struct{}{}
				}
				return nil
			}, epIDStr); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("%w: query episode_sessions: %v", ErrStore, err)
		}
		if err = sqlite.ForEach(conn, `SELECT repository_id, worktree_id FROM work_bindings WHERE episode_id = ?`,
			func(stmt *sqlite3.Stmt) error {
				for _, idx := range []int{0, 1} {
					if v := sqlite.ScanNullText(stmt, idx); v != nil {
						addRef(*v)
					}
				}
				return nil
			}, epIDStr); err != nil {
			return nil, nil, nil, nil, fmt.Errorf("%w: query episode work closure: %v", ErrStore, err)
		}
	}
	return refs, obsIDs, sessSet, wsSet, nil
}

func collectWorkstreamPayloadRefs(conn *sqlite3.Conn, taskIDs, wsIDs []string, dst *[]string) error {
	extractJSON := func(raw string) {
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
		if wp.RepositoryInstanceID != nil && *wp.RepositoryInstanceID != "" {
			*dst = append(*dst, *wp.RepositoryInstanceID)
		}
		if wp.ActiveWorktreeInstanceID != nil && *wp.ActiveWorktreeInstanceID != "" {
			*dst = append(*dst, *wp.ActiveWorktreeInstanceID)
		}
		for _, w := range wp.WorktreeInstanceIDs {
			if w != "" {
				*dst = append(*dst, w)
			}
		}
	}
	queryCol := func(col string, ids []string) error {
		for start := 0; start < len(ids); start += AdmissionChunkSize {
			chunk := ids[start:min(start+AdmissionChunkSize, len(ids))]
			args := make([]any, len(chunk))
			for i, id := range chunk {
				args[i] = id
			}
			q := `SELECT repository_id, worktree_id, payload_json FROM work_episodes WHERE boundary_status = 'workstream' AND ` + col +
				` IN (` + sqlite.Placeholders(len(chunk)) + `)`
			if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
				for _, idx := range []int{0, 1} {
					if v := sqlite.ScanNullText(stmt, idx); v != nil && *v != "" {
						*dst = append(*dst, *v)
					}
				}
				extractJSON(stmt.ColumnText(2))
				return nil
			}, args...); err != nil {
				return fmt.Errorf("%w: query workstreams %s: %v", ErrStore, col, err)
			}
		}
		return nil
	}
	if err := queryCol("task_id", taskIDs); err != nil {
		return err
	}
	return queryCol("workstream_id", wsIDs)
}

func anyObservationOrEpisodeSuppressedInDB(
	conn *sqlite3.Conn, epIDStr, revIDStr string, obsIDs, baseSuppHashes []string,
) (bool, error) {
	allSuppSet := make(map[string]struct{}, len(baseSuppHashes)+len(obsIDs)*2)
	obsRefSet := make(map[string]struct{}, len(obsIDs)*2)
	obsAndEpSet := make(map[string]struct{}, len(obsIDs)*2+2)
	for _, h := range baseSuppHashes {
		if h != "" {
			allSuppSet[h] = struct{}{}
		}
	}
	for _, id := range obsIDs {
		obsRefSet[id] = struct{}{}
		obsAndEpSet[id] = struct{}{}
		allSuppSet[id] = struct{}{}
		sum := sha256.Sum256([]byte("evertrace.suppression_ref.v1:" + id))
		allSuppSet[hex.EncodeToString(sum[:])] = struct{}{}
	}
	for _, s := range []string{epIDStr, revIDStr} {
		if s != "" {
			obsAndEpSet[s] = struct{}{}
		}
	}

	// Include receipts and search_docs suppression hashes for the episode's observations.
	for start := 0; start < len(obsIDs); start += AdmissionChunkSize {
		chunk := obsIDs[start:min(start+AdmissionChunkSize, len(obsIDs))]
		args := make([]any, len(chunk))
		for i, id := range chunk {
			args[i] = id
		}
		q := `SELECT source_receipt_id FROM source_records WHERE source_observation_id IN (` +
			sqlite.Placeholders(len(chunk)) + `)`
		if err := sqlite.ForEach(conn, q, func(stmt *sqlite3.Stmt) error {
			if rec := stmt.ColumnText(0); rec != "" {
				obsRefSet[rec] = struct{}{}
				obsAndEpSet[rec] = struct{}{}
				allSuppSet[rec] = struct{}{}
			}
			return nil
		}, args...); err != nil {
			return true, fmt.Errorf("%w: query source_records receipts: %v", ErrStore, err)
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
			if h := stmt.ColumnText(0); h != "" {
				allSuppSet[h] = struct{}{}
			}
			return nil
		}, args...); err != nil {
			return true, fmt.Errorf("%w: query search_docs suppression: %v", ErrStore, err)
		}
	}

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
		SELECT EXISTS (SELECT 1 FROM derivation_runs WHERE status = 'succeeded' AND fingerprint = ?)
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
		SELECT COUNT(*) FROM derivation_runs WHERE episode_id = ? AND status = 'succeeded'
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
	case model.PhaseImplement, model.PhaseDiagnose, model.PhaseVerify,
		model.PhaseDesign, model.PhaseRecover, model.PhaseDeliver:
		return true
	default:
		return false
	}
}
