package ops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"evertrace/core/model"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

type PurgePreviewDetails struct {
	RepositoryID                           model.RepositoryID       `json:"repository_id"`
	RepositoryRevision                     uint32                   `json:"repository_revision"`
	DeletionGeneration                     uint64                   `json:"deletion_generation"`
	PlannedExclusiveCasCount               uint32                   `json:"planned_exclusive_cas_count"`
	SharedCasRetainedCount                 uint32                   `json:"shared_cas_retained_count"`
	RepositoryDerivedGlobalDependencyCount uint32                   `json:"repository_derived_global_dependency_count"`
	AffectedSessionCount                   uint32                   `json:"affected_session_count"`
	AffectedEvidenceReceiptCaptureCount    uint32                   `json:"affected_evidence_receipt_capture_count"`
	AffectedWorkCount                      uint32                   `json:"affected_work_count"`
	AffectedAtomCount                      uint32                   `json:"affected_atom_count"`
	AffectedProcedureCount                 uint32                   `json:"affected_procedure_count"`
	AffectedResultEvidenceCount            uint32                   `json:"affected_result_evidence_count"`
	AffectedArtifactCount                  uint32                   `json:"affected_artifact_count"`
	AffectedRecoveryCount                  uint32                   `json:"affected_recovery_count"`
	AffectedRecallDerivedCount             uint32                   `json:"affected_recall_derived_count"`
	RelationshipOnlyCount                  uint32                   `json:"relationship_only_count"`
	EstimatedReclaimableBytes              *uint64                  `json:"estimated_reclaimable_bytes"`
	Blockers                               []RepositoryPurgeBlocker `json:"blockers"`
	DownstreamSupportRevalidationCount     uint32                   `json:"downstream_support_revalidation_count"`
	DependentProcedureReviewHoldCount      uint32                   `json:"dependent_procedure_review_hold_count"`
}

type PurgePreviewResult struct {
	Frontier           uint64                `json:"frontier"`
	Status             DeletionPreviewStatus `json:"status"`
	Preview            *PurgePreviewDetails  `json:"preview"`
	PermitsPending     bool                  `json:"permits_pending"`
	CurrentRevisionRef *string               `json:"current_revision_ref"`
}

func (s *Service) PurgePreview(ctx context.Context, repoID model.RepositoryID, expectedRevision uint32) (*PurgePreviewResult, error) {
	if err := repoID.Validate(); err != nil || expectedRevision == 0 {
		return nil, model.NewError(model.ErrorInvalidInput, "invalid repository_id or expected_revision")
	}

	var out *PurgePreviewResult
	err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		var innerErr error
		out, innerErr = maintBuildPurgePreview(rx, s.store.DataDir(), repoID, expectedRevision)
		return innerErr
	})
	if err != nil {
		return nil, opsMapStoreErr(err)
	}
	return out, nil
}

func maintBuildPurgePreview(rx *store.ReadTx, dataDir string, repoID model.RepositoryID, expectedRev uint32) (*PurgePreviewResult, error) {
	meta, err := rx.GetStoreMeta()
	if err != nil {
		return nil, err
	}
	frontier := opsUint64(meta.SeqCounter)
	repoStr := repoID.String()

	if gen, err := govQueryRow(rx.Conn(), `SELECT deletion_generation FROM scope_purges WHERE repository_id = ?`, func(stmt *sqlite3.Stmt) (uint64, error) {
		return opsUint64(stmt.ColumnInt64(0)), nil
	}, repoStr); err == nil {
		revRef := fmt.Sprintf("repository-purge-generation-%d", gen)
		return &PurgePreviewResult{
			Frontier:           frontier,
			Status:             DeletionPreviewNoDelta,
			CurrentRevisionRef: &revRef,
		}, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}

	repoRow, err := rx.GetRepository(repoStr)
	if errors.Is(err, store.ErrNotFound) {
		return &PurgePreviewResult{Frontier: frontier, Status: DeletionPreviewUnavailable}, nil
	}
	if err != nil {
		return nil, err
	}
	actualRevRef := fmt.Sprintf("%s@%d", repoStr, repoRow.RepositoryRevision)
	if repoRow.RepositoryRevision != int64(expectedRev) {
		return &PurgePreviewResult{
			Frontier:           frontier,
			Status:             DeletionPreviewUnavailable,
			CurrentRevisionRef: &actualRevRef,
		}, nil
	}

	conn := rx.Conn()
	var qErr error
	countQ := func(q string, args ...any) uint32 {
		if qErr != nil {
			return 0
		}
		n, err := opsQuerySingleInt64(conn, q, args...)
		if err != nil {
			qErr = err
			return 0
		}
		return uint32(opsUint64(n))
	}

	closure, err := maintCollectRepoClosure(rx, repoStr)
	if err != nil {
		return nil, err
	}

	sessCnt := countQ(`SELECT COUNT(*) FROM sessions WHERE resolved_repository_id = ? OR prospective_repository_id = ?`, repoStr, repoStr)
	evCnt := countQ(`SELECT COUNT(*) FROM source_records WHERE repository_id = ?`, repoStr)
	wsCnt := countQ(`SELECT COUNT(DISTINCT workstream_id) FROM workstreams WHERE repository_id = ?`, repoStr)
	epCnt := countQ(`SELECT COUNT(DISTINCT episode_id) FROM work_episodes WHERE repository_id = ?`, repoStr)
	attCnt := countQ(`SELECT COUNT(DISTINCT attempt_id) FROM work_attempts WHERE repository_id = ?`, repoStr)
	resEvCnt := countQ(`SELECT COUNT(DISTINCT re.result_evidence_id) FROM result_evidence re JOIN work_attempts wa ON wa.attempt_id = re.attempt_id WHERE wa.repository_id = ?`, repoStr)
	artCnt := countQ(`SELECT COUNT(DISTINCT work_artifact_id) FROM work_artifacts WHERE repository_id = ?`, repoStr)
	recCnt := countQ(`SELECT COUNT(*) FROM recovery_bundles WHERE repository_id = ?`, repoStr)
	recallTrigCnt := countQ(`SELECT COUNT(*) FROM recall_triggers WHERE repository_id = ?`, repoStr)
	recallNeedCnt := countQ(`SELECT COUNT(*) FROM recall_needs WHERE repository_id = ?`, repoStr)
	if qErr != nil {
		return nil, qErr
	}

	atomIDSet := make(map[string]struct{})
	procIDSet := make(map[string]struct{})
	targetIDSet := make(map[string]struct{})
	addTarget := func(id string) {
		if id != "" {
			targetIDSet[id] = struct{}{}
		}
	}
	if err := govForEachRow(conn, `
		SELECT atom_id, revision_id, COALESCE(repository_id, ''),
		       COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM atoms
	`, func(stmt *sqlite3.Stmt) error {
		aID := stmt.ColumnText(0)
		revID := stmt.ColumnText(1)
		rID := stmt.ColumnText(2)
		wID := stmt.ColumnText(3)
		tID := stmt.ColumnText(4)
		_, wtMatch := closure.repoWorktrees[wID]
		_, taskMatch := closure.repoTasks[tID]
		if rID == repoStr || (rID == "" && ((wID != "" && wtMatch) || (tID != "" && taskMatch))) {
			atomIDSet[aID] = struct{}{}
			addTarget(aID)
			addTarget(revID)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	if err := govForEachRow(conn, `
		SELECT procedure_id, revision_id, COALESCE(repository_id, ''), COALESCE(worktree_id, '')
		FROM procedures
	`, func(stmt *sqlite3.Stmt) error {
		pID := stmt.ColumnText(0)
		revID := stmt.ColumnText(1)
		rID := stmt.ColumnText(2)
		wID := stmt.ColumnText(3)
		_, wtMatch := closure.repoWorktrees[wID]
		if rID == repoStr || (rID == "" && wID != "" && wtMatch) {
			procIDSet[pID] = struct{}{}
			addTarget(pID)
			addTarget(revID)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	atomCnt := uint32(len(atomIDSet))
	procCnt := uint32(len(procIDSet))
	repoTargetIDs := make([]string, 0, len(targetIDSet))
	for id := range targetIDSet {
		repoTargetIDs = append(repoTargetIDs, id)
	}
	sort.Strings(repoTargetIDs)

	repoCAS, err := opsQueryStrings(conn, `
		SELECT DISTINCT cas_ref FROM source_records WHERE repository_id = ? AND archive_mode <> 'external_indexed' AND cas_ref <> ''
		UNION
		SELECT DISTINCT content_blob_ref FROM work_artifacts WHERE repository_id = ? AND content_blob_ref IS NOT NULL AND content_blob_ref <> ''
	`, repoStr, repoStr)
	if err != nil {
		return nil, err
	}
	var exclCAS, sharedCAS uint32
	var reclaimBytes uint64
	hasReclaim := false
	for _, ref := range repoCAS {
		otherCnt, err := opsQuerySingleInt64(conn, `
			SELECT (
				SELECT COUNT(*) FROM source_records WHERE cas_ref = ? AND (repository_id IS NULL OR repository_id <> ?)
			) + (
				SELECT COUNT(*) FROM work_artifacts WHERE content_blob_ref = ? AND (repository_id IS NULL OR repository_id <> ?)
			)
		`, ref, repoStr, ref, repoStr)
		if err != nil {
			return nil, err
		}
		if otherCnt > 0 {
			sharedCAS++
		} else {
			exclCAS++
			if sz, ok := maintCASBlobSize(dataDir, ref); ok {
				reclaimBytes += sz
				hasReclaim = true
			}
		}
	}
	var estBytes *uint64
	if hasReclaim || exclCAS == 0 {
		estBytes = &reclaimBytes
	}

	contractCnt, procHoldCnt, err := maintCountDownstreamImpacts(conn, repoTargetIDs)
	if err != nil {
		return nil, err
	}

	repoGlobalDepCnt, err := maintCountRepoDerivedGlobalDeps(
		conn, repoStr, closure.repoWorktrees, closure.repoTasks,
	)
	if err != nil {
		return nil, err
	}
	crossScopeCnt := uint32(len(closure.crossScopeTasks))
	relCnt := countQ(`SELECT COUNT(*) FROM relations WHERE source_id = ? OR target_id = ?`, repoStr, repoStr)
	if qErr != nil {
		return nil, qErr
	}

	blockers := make([]RepositoryPurgeBlocker, 0)
	if repoGlobalDepCnt > 0 {
		blockers = append(blockers, BlockerRepoDerivedGlobalDep)
	}
	if crossScopeCnt > 0 {
		blockers = append(blockers, BlockerCrossScopeDependency)
	}

	preview := &PurgePreviewDetails{
		RepositoryID:                           repoID,
		RepositoryRevision:                     expectedRev,
		DeletionGeneration:                     opsUint64(meta.ScopePurgeGeneration) + 1,
		PlannedExclusiveCasCount:               exclCAS,
		SharedCasRetainedCount:                 sharedCAS,
		RepositoryDerivedGlobalDependencyCount: repoGlobalDepCnt,
		AffectedSessionCount:                   sessCnt,
		AffectedEvidenceReceiptCaptureCount:    evCnt,
		AffectedWorkCount:                      wsCnt + epCnt + attCnt,
		AffectedAtomCount:                      atomCnt,
		AffectedProcedureCount:                 procCnt,
		AffectedResultEvidenceCount:            resEvCnt,
		AffectedArtifactCount:                  artCnt,
		AffectedRecoveryCount:                  recCnt,
		AffectedRecallDerivedCount:             recallTrigCnt + recallNeedCnt,
		RelationshipOnlyCount:                  relCnt,
		EstimatedReclaimableBytes:              estBytes,
		Blockers:                               blockers,
		DownstreamSupportRevalidationCount:     contractCnt,
		DependentProcedureReviewHoldCount:      procHoldCnt,
	}
	return &PurgePreviewResult{
		Frontier:           frontier,
		Status:             DeletionPreviewAvailable,
		Preview:            preview,
		PermitsPending:     len(blockers) == 0,
		CurrentRevisionRef: &actualRevRef,
	}, nil
}

type maintClosureEntityKind uint8

const (
	maintEntityAtom maintClosureEntityKind = iota + 1
	maintEntityProcedure
	maintEntityCoreMembership
	maintEntitySupportContract
)

type maintClosureEntity struct {
	kind maintClosureEntityKind
	id   string
}

type maintScopeInfo struct {
	kind   string
	repoID string
	wtID   string
	taskID string
}

func (s maintScopeInfo) isLocalToRepo(repoStr string, repoWorktrees, repoTasks map[string]struct{}) bool {
	switch s.kind {
	case "repository":
		return s.repoID == repoStr
	case "worktree":
		if s.repoID == repoStr {
			return true
		}
		_, ok := repoWorktrees[s.wtID]
		return s.wtID != "" && ok
	case "task":
		_, ok := repoTasks[s.taskID]
		return s.taskID != "" && ok
	default:
		return false
	}
}

type maintRepoClosure struct {
	repoWorktrees   map[string]struct{}
	repoTasks       map[string]struct{}
	crossScopeTasks map[string]struct{}
}

func maintCollectRepoClosure(rx *store.ReadTx, repoStr string) (*maintRepoClosure, error) {
	conn := rx.Conn()
	repoWorktrees := make(map[string]struct{})
	if err := govForEachRow(conn, `
		SELECT DISTINCT worktree_id FROM worktrees WHERE repository_id = ?
	`, func(stmt *sqlite3.Stmt) error {
		if id := stmt.ColumnText(0); id != "" {
			repoWorktrees[id] = struct{}{}
		}
		return nil
	}, repoStr); err != nil {
		return nil, err
	}

	repoTasks := make(map[string]struct{})
	addTask := func(id string) {
		if id != "" {
			repoTasks[id] = struct{}{}
		}
	}

	if err := govForEachRow(conn, `
		SELECT DISTINCT task_id FROM workstreams
		 WHERE repository_id = ?
		    OR ((repository_id IS NULL OR repository_id = ?)
		        AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		UNION
		SELECT DISTINCT task_id FROM work_episodes
		 WHERE repository_id = ?
		    OR ((repository_id IS NULL OR repository_id = ?)
		        AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		    OR workstream_id IN (
		        SELECT workstream_id FROM workstreams
		        WHERE repository_id = ?
		           OR ((repository_id IS NULL OR repository_id = ?)
		               AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		    )
		UNION
		SELECT DISTINCT task_id FROM work_attempts
		 WHERE repository_id = ?
		    OR ((repository_id IS NULL OR repository_id = ?)
		        AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		    OR workstream_id IN (
		        SELECT workstream_id FROM workstreams
		        WHERE repository_id = ?
		           OR ((repository_id IS NULL OR repository_id = ?)
		               AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		    )
		UNION
		SELECT DISTINCT task_id FROM work_artifacts
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT primary_task_id FROM work_bindings
		 WHERE primary_task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		        OR primary_workstream_id IN (
		            SELECT workstream_id FROM workstreams
		            WHERE repository_id = ?
		               OR ((repository_id IS NULL OR repository_id = ?)
		                   AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?))
		        ))
		UNION
		SELECT DISTINCT task_id FROM atoms
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT task_id FROM proposals
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT task_id FROM source_records
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT task_id FROM semantic_digests
		 WHERE task_id IS NOT NULL
		   AND (repository_id = ?
		        OR ((repository_id IS NULL OR repository_id = ?)
		            AND worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)))
		UNION
		SELECT DISTINCT e.task_id
		FROM work_episodes e
		JOIN episode_sessions es ON es.episode_id = e.episode_id
		JOIN sessions s ON s.session_id = es.session_id
		WHERE s.resolved_repository_id = ?
		   OR s.prospective_repository_id = ?
		   OR s.resolved_worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)
		   OR s.prospective_worktree_id IN (SELECT worktree_id FROM worktrees WHERE repository_id = ?)
	`, func(stmt *sqlite3.Stmt) error {
		addTask(stmt.ColumnText(0))
		return nil
	},
		repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr, repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr, repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr, repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr,
		repoStr, repoStr, repoStr, repoStr,
	); err != nil {
		return nil, err
	}

	if err := govForEachRow(conn, `SELECT task_id, payload_json FROM tasks`, func(stmt *sqlite3.Stmt) error {
		tid := stmt.ColumnText(0)
		raw := stmt.ColumnText(1)
		if tid == "" || raw == "" {
			return nil
		}
		var tp struct {
			ScopeMemberships []struct {
				RepositoryInstanceID *string  `json:"repository_instance_id"`
				RepositoryID         *string  `json:"repository_id"`
				WorktreeInstanceID   *string  `json:"worktree_instance_id"`
				WorktreeID           *string  `json:"worktree_id"`
				WorktreeInstanceIDs  []string `json:"worktree_instance_ids"`
				WorktreeIDs          []string `json:"worktree_ids"`
			} `json:"scope_memberships"`
		}
		if json.Unmarshal([]byte(raw), &tp) != nil {
			return nil
		}
		for _, sm := range tp.ScopeMemberships {
			if (sm.RepositoryInstanceID != nil && *sm.RepositoryInstanceID == repoStr) ||
				(sm.RepositoryID != nil && *sm.RepositoryID == repoStr) {
				addTask(tid)
				return nil
			}
			for _, wPtr := range []*string{sm.WorktreeInstanceID, sm.WorktreeID} {
				if wPtr != nil {
					if _, ok := repoWorktrees[*wPtr]; ok {
						addTask(tid)
						return nil
					}
				}
			}
			for _, w := range append(sm.WorktreeInstanceIDs, sm.WorktreeIDs...) {
				if _, ok := repoWorktrees[w]; ok {
					addTask(tid)
					return nil
				}
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	purgedRepos := make(map[string]struct{})
	if err := govForEachRow(conn, `SELECT DISTINCT repository_id FROM scope_purges`, func(stmt *sqlite3.Stmt) error {
		if id := stmt.ColumnText(0); id != "" {
			purgedRepos[id] = struct{}{}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	crossScopeTasks := make(map[string]struct{})
	checkOtherRepo := func(tid, rid string) bool {
		if rid == "" || rid == repoStr {
			return false
		}
		if _, purged := purgedRepos[rid]; purged {
			return false
		}
		crossScopeTasks[tid] = struct{}{}
		return true
	}
	checkOtherWt := func(tid, wtID string) (bool, error) {
		if wtID == "" {
			return false, nil
		}
		repos, err := revResolveWorktreeRepos(rx, wtID)
		if err != nil {
			return false, err
		}
		for _, r := range repos {
			if checkOtherRepo(tid, r) {
				return true, nil
			}
		}
		return false, nil
	}

	for tid := range repoTasks {
		repos, err := rx.ResolveTaskControllingRepos(tid)
		if err != nil {
			return nil, err
		}
		matched := false
		for _, rid := range repos {
			if checkOtherRepo(tid, rid) {
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		if err := govForEachRow(conn, `
			SELECT DISTINCT COALESCE(repository_id, ''), COALESCE(worktree_id, '')
			FROM work_artifacts WHERE task_id = ?
		`, func(stmt *sqlite3.Stmt) error {
			if matched {
				return nil
			}
			if checkOtherRepo(tid, stmt.ColumnText(0)) {
				matched = true
				return nil
			}
			hit, err := checkOtherWt(tid, stmt.ColumnText(1))
			if hit {
				matched = true
			}
			return err
		}, tid); err != nil {
			return nil, err
		}
		if matched {
			continue
		}
		if err := govForEachRow(conn, `
			SELECT DISTINCT COALESCE(s.resolved_repository_id, ''),
			                COALESCE(s.prospective_repository_id, ''),
			                COALESCE(s.resolved_worktree_id, ''),
			                COALESCE(s.prospective_worktree_id, '')
			FROM work_episodes e
			JOIN episode_sessions es ON es.episode_id = e.episode_id
			JOIN sessions s ON s.session_id = es.session_id
			WHERE e.task_id = ?
		`, func(stmt *sqlite3.Stmt) error {
			if matched {
				return nil
			}
			if checkOtherRepo(tid, stmt.ColumnText(0)) || checkOtherRepo(tid, stmt.ColumnText(1)) {
				matched = true
				return nil
			}
			for _, col := range []int{2, 3} {
				hit, err := checkOtherWt(tid, stmt.ColumnText(col))
				if err != nil {
					return err
				}
				if hit {
					matched = true
					return nil
				}
			}
			return nil
		}, tid); err != nil {
			return nil, err
		}
	}

	return &maintRepoClosure{
		repoWorktrees:   repoWorktrees,
		repoTasks:       repoTasks,
		crossScopeTasks: crossScopeTasks,
	}, nil
}

func maintCountRepoDerivedGlobalDeps(
	conn *sqlite3.Conn, repoStr string, repoWorktrees, repoTasks map[string]struct{},
) (uint32, error) {
	repoRefSet := make(map[string]struct{})
	addRepoRef := func(ref string) {
		if ref != "" {
			repoRefSet[ref] = struct{}{}
		}
	}
	inRepoScope := func(rID, wID, tID string) bool {
		if rID == repoStr {
			return true
		}
		if rID != "" {
			return false
		}
		if wID != "" {
			if _, ok := repoWorktrees[wID]; ok {
				return true
			}
		}
		if tID != "" {
			if _, ok := repoTasks[tID]; ok {
				return true
			}
		}
		return false
	}

	if err := govForEachRow(conn, `
		SELECT source_observation_id, source_receipt_id,
		       COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM source_records
	`, func(stmt *sqlite3.Stmt) error {
		if inRepoScope(stmt.ColumnText(2), stmt.ColumnText(3), stmt.ColumnText(4)) {
			addRepoRef(stmt.ColumnText(0))
			addRepoRef(stmt.ColumnText(1))
		}
		return nil
	}); err != nil {
		return 0, err
	}
	if err := govForEachRow(conn, `
		SELECT source_observation_id, source_receipt_id
		FROM source_records
		WHERE source_instance_id IN (
		    SELECT source_instance_id FROM sessions
		    WHERE source_instance_id IS NOT NULL
		      AND (resolved_repository_id = ? OR prospective_repository_id = ?)
		)
	`, func(stmt *sqlite3.Stmt) error {
		addRepoRef(stmt.ColumnText(0))
		addRepoRef(stmt.ColumnText(1))
		return nil
	}, repoStr, repoStr); err != nil {
		return 0, err
	}

	repoEpisodes := make(map[string]struct{})
	if err := govForEachRow(conn, `
		SELECT episode_id, revision_id,
		       COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM work_episodes
	`, func(stmt *sqlite3.Stmt) error {
		if inRepoScope(stmt.ColumnText(2), stmt.ColumnText(3), stmt.ColumnText(4)) {
			epID := stmt.ColumnText(0)
			repoEpisodes[epID] = struct{}{}
			addRepoRef(epID)
			addRepoRef(stmt.ColumnText(1))
		}
		return nil
	}); err != nil {
		return 0, err
	}
	if err := govForEachRow(conn, `
		SELECT episode_id, revision_id
		FROM work_episodes
		WHERE workstream_id IN (SELECT workstream_id FROM workstreams WHERE repository_id = ?)
	`, func(stmt *sqlite3.Stmt) error {
		epID := stmt.ColumnText(0)
		repoEpisodes[epID] = struct{}{}
		addRepoRef(epID)
		addRepoRef(stmt.ColumnText(1))
		return nil
	}, repoStr); err != nil {
		return 0, err
	}

	if err := govForEachRow(conn, `
		SELECT semantic_digest_id, COALESCE(episode_id, ''),
		       COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM semantic_digests
	`, func(stmt *sqlite3.Stmt) error {
		epID := stmt.ColumnText(1)
		_, epHit := repoEpisodes[epID]
		if epHit || inRepoScope(stmt.ColumnText(2), stmt.ColumnText(3), stmt.ColumnText(4)) {
			addRepoRef(stmt.ColumnText(0))
		}
		return nil
	}); err != nil {
		return 0, err
	}

	if err := govForEachRow(conn, `SELECT job_id FROM capability_inventories WHERE repository_id = ?`, func(stmt *sqlite3.Stmt) error {
		addRepoRef(stmt.ColumnText(0))
		return nil
	}, repoStr); err != nil {
		return 0, err
	}

	entityIDs := make(map[maintClosureEntity][]string)
	revToEntity := make(map[string]maintClosureEntity)
	scTargetEntity := make(map[string]maintClosureEntity)
	directEntities := make(map[maintClosureEntity]struct{})
	reverseDeps := make(map[string][]maintClosureEntity)
	atomScopeByRev := make(map[string]maintScopeInfo)
	procScopeByRev := make(map[string]maintScopeInfo)
	coreScopeByRev := make(map[string]maintScopeInfo)
	extraRelTargets := make(map[string][]string)

	var seeds []maintClosureEntity
	seedSet := make(map[maintClosureEntity]struct{})
	addSeed := func(ent maintClosureEntity) {
		if _, ok := seedSet[ent]; !ok {
			seedSet[ent] = struct{}{}
			seeds = append(seeds, ent)
		}
	}
	addDep := func(ent maintClosureEntity, dep string) {
		if dep == "" {
			return
		}
		if _, ok := repoRefSet[dep]; ok {
			addSeed(ent)
			return
		}
		reverseDeps[dep] = append(reverseDeps[dep], ent)
	}
	addDeps := func(ent maintClosureEntity, deps []string) {
		for _, dep := range deps {
			addDep(ent, dep)
		}
	}

	if err := govForEachRow(conn, `
		SELECT revision_id, atom_id, COALESCE(parent_revision_id, ''), scope_kind,
		       COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, ''),
		       payload_json
		FROM atoms
	`, func(stmt *sqlite3.Stmt) error {
		revID := stmt.ColumnText(0)
		atomID := stmt.ColumnText(1)
		parentRev := stmt.ColumnText(2)
		scope := maintScopeInfo{
			kind:   stmt.ColumnText(3),
			repoID: stmt.ColumnText(4),
			wtID:   stmt.ColumnText(5),
			taskID: stmt.ColumnText(6),
		}
		raw := stmt.ColumnText(7)

		ent := maintClosureEntity{kind: maintEntityAtom, id: atomID}
		entityIDs[ent] = append(entityIDs[ent], revID, atomID)
		revToEntity[revID] = ent
		revToEntity[atomID] = ent
		atomScopeByRev[revID] = scope
		if scope.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
			directEntities[ent] = struct{}{}
			addSeed(ent)
		}
		addDep(ent, parentRev)

		var parsed govAtomPayloadJSON
		if raw != "" && json.Unmarshal([]byte(raw), &parsed) == nil {
			if parsed.ParentRevisionID != nil {
				addDep(ent, *parsed.ParentRevisionID)
			}
			addDeps(ent, parsed.Value.CriticalRevisionRefs)
			addDeps(ent, parsed.SourceObservationRefs)
			addDeps(ent, parsed.EvidenceRefs)
			addDeps(ent, parsed.SupersedesRevisionRefs)
			addDeps(ent, parsed.SupportsRevisionRefs)
			addDeps(ent, parsed.ContradictsRevisionRefs)
		}
		return nil
	}); err != nil {
		return 0, err
	}

	if err := govForEachRow(conn, `
		SELECT revision_id, procedure_id, scope_kind,
		       COALESCE(repository_id, ''), COALESCE(worktree_id, ''), payload_json
		FROM procedures
	`, func(stmt *sqlite3.Stmt) error {
		revID := stmt.ColumnText(0)
		procID := stmt.ColumnText(1)
		scope := maintScopeInfo{
			kind:   stmt.ColumnText(2),
			repoID: stmt.ColumnText(3),
			wtID:   stmt.ColumnText(4),
		}
		raw := stmt.ColumnText(5)

		ent := maintClosureEntity{kind: maintEntityProcedure, id: procID}
		entityIDs[ent] = append(entityIDs[ent], revID, procID)
		revToEntity[revID] = ent
		revToEntity[procID] = ent
		procScopeByRev[revID] = scope
		if scope.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
			directEntities[ent] = struct{}{}
			addSeed(ent)
		}

		var parsed govProcedurePayloadJSON
		if raw != "" && json.Unmarshal([]byte(raw), &parsed) == nil {
			if parsed.ParentRevisionID != nil {
				addDep(ent, *parsed.ParentRevisionID)
			}
			addDeps(ent, parsed.Draft.EvidenceRefs)
			addDeps(ent, parsed.Draft.SupportRevisionRefs)
			addDeps(ent, parsed.EvidenceRefs)
			addDeps(ent, parsed.SupportRevisionRefs)
		}
		return nil
	}); err != nil {
		return 0, err
	}

	if err := govForEachRow(conn, `
		SELECT membership_revision_id, core_membership_id, scope_kind,
		       COALESCE(repository_id, ''), atom_revision_id, support_contract_ref, payload_json
		FROM core_memberships
	`, func(stmt *sqlite3.Stmt) error {
		revID := stmt.ColumnText(0)
		coreID := stmt.ColumnText(1)
		scope := maintScopeInfo{
			kind:   stmt.ColumnText(2),
			repoID: stmt.ColumnText(3),
		}
		atomRevID := stmt.ColumnText(4)
		scRef := stmt.ColumnText(5)
		raw := stmt.ColumnText(6)

		ent := maintClosureEntity{kind: maintEntityCoreMembership, id: coreID}
		entityIDs[ent] = append(entityIDs[ent], revID, coreID)
		revToEntity[revID] = ent
		revToEntity[coreID] = ent
		coreScopeByRev[revID] = scope
		if scope.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
			directEntities[ent] = struct{}{}
			addSeed(ent)
		}
		addDep(ent, atomRevID)
		addDep(ent, scRef)

		var parsed govCoreMembershipPayloadJSON
		if raw != "" && json.Unmarshal([]byte(raw), &parsed) == nil {
			addDep(ent, parsed.AtomRevisionID)
			addDep(ent, parsed.SupportContractRef)
			addDeps(ent, parsed.AuthorizationRevisionRefs)
			if parsed.SupersedesMembershipRevisionID != nil {
				addDep(ent, *parsed.SupersedesMembershipRevisionID)
			}
			addDep(ent, parsed.CreatedByAcceptanceRef)
		}
		return nil
	}); err != nil {
		return 0, err
	}

	if err := govForEachRow(conn, `
		SELECT support_contract_revision_id, successor_ref, contract_json
		FROM support_contracts
	`, func(stmt *sqlite3.Stmt) error {
		scID := stmt.ColumnText(0)
		succRef := stmt.ColumnText(1)
		raw := stmt.ColumnText(2)

		var parsed govSupportContractPayloadJSON
		if raw != "" {
			_ = json.Unmarshal([]byte(raw), &parsed)
		}
		if succRef == "" {
			succRef = parsed.SuccessorRevisionOrMembershipRef
		}

		var targetEnt maintClosureEntity
		if owner, ok := revToEntity[succRef]; ok {
			targetEnt = owner
		} else {
			targetEnt = maintClosureEntity{kind: maintEntitySupportContract, id: scID}
		}
		scTargetEntity[scID] = targetEnt
		entityIDs[targetEnt] = append(entityIDs[targetEnt], scID)

		addDeps(targetEnt, parsed.SupportRevisionRefs)
		addDeps(targetEnt, parsed.AuthorizationRevisionRefs)
		addDeps(targetEnt, parsed.DependencyRefs)
		return nil
	}); err != nil {
		return 0, err
	}

	if err := govForEachRow(conn, `
		SELECT relation_kind, source_id, target_id
		FROM relations
		WHERE relation_kind IN (
			'atom_from_source_observation',
			'atom_derived_from',
			'atom_supersedes',
			'atom_supports',
			'atom_contradicts',
			'procedure_from_source_observation',
			'procedure_derived_from',
			'support_contract_supports_revision',
			'support_contract_depends_on'
		)
	`, func(stmt *sqlite3.Stmt) error {
		srcID := stmt.ColumnText(1)
		dstID := stmt.ColumnText(2)
		if srcID == "" || dstID == "" {
			return nil
		}
		if ent, ok := revToEntity[srcID]; ok {
			addDep(ent, dstID)
		} else if ent, ok := scTargetEntity[srcID]; ok {
			addDep(ent, dstID)
		} else {
			extraRelTargets[srcID] = append(extraRelTargets[srcID], dstID)
		}
		return nil
	}); err != nil {
		return 0, err
	}

	closureIDs := make(map[string]struct{}, len(repoRefSet)+len(seeds)*2)
	for ref := range repoRefSet {
		closureIDs[ref] = struct{}{}
	}
	visited := make(map[maintClosureEntity]struct{}, len(seeds))
	queue := append([]maintClosureEntity(nil), seeds...)
	for len(queue) > 0 {
		ent := queue[0]
		queue = queue[1:]
		if _, seen := visited[ent]; seen {
			continue
		}
		visited[ent] = struct{}{}
		for _, id := range entityIDs[ent] {
			if id == "" {
				continue
			}
			if _, exists := closureIDs[id]; !exists {
				closureIDs[id] = struct{}{}
				for _, dependent := range reverseDeps[id] {
					if _, depSeen := visited[dependent]; !depSeen {
						queue = append(queue, dependent)
					}
				}
			}
		}
	}

	var depCount uint32
	for ent := range visited {
		if _, isDirect := directEntities[ent]; !isDirect {
			depCount++
		}
	}

	hasClosureRef := func(ref string) bool {
		if ref == "" {
			return false
		}
		_, ok := closureIDs[ref]
		return ok
	}
	hasAnyClosureRef := func(refs []string) bool {
		for _, r := range refs {
			if hasClosureRef(r) {
				return true
			}
		}
		return false
	}

	blockingProposals := make(map[string]struct{})
	if err := govForEachRow(conn, `
		SELECT proposal_id, proposal_revision_id, target_kind,
		       COALESCE(target_id, ''), COALESCE(base_revision_id, ''),
		       operation, COALESCE(scope_kind, ''), COALESCE(repository_id, ''),
		       COALESCE(worktree_id, ''), COALESCE(task_id, ''), payload_json
		FROM proposals
		WHERE is_current = 1
		  AND status IN ('pending', 'validating', 'deferred')
	`, func(stmt *sqlite3.Stmt) error {
		propID := stmt.ColumnText(0)
		propRevID := stmt.ColumnText(1)
		targetKind := stmt.ColumnText(2)
		targetID := stmt.ColumnText(3)
		baseRevID := stmt.ColumnText(4)
		sqlScope := maintScopeInfo{
			kind:   stmt.ColumnText(6),
			repoID: stmt.ColumnText(7),
			wtID:   stmt.ColumnText(8),
			taskID: stmt.ColumnText(9),
		}
		raw := stmt.ColumnText(10)

		var parsed govProposalPayloadJSON
		hasParsed := raw != "" && json.Unmarshal([]byte(raw), &parsed) == nil
		if hasParsed {
			if targetID == "" {
				targetID = parsed.targetIDString()
			}
			if baseRevID == "" && parsed.BaseRevisionID != nil {
				baseRevID = *parsed.BaseRevisionID
			}
		}

		refsClosure := hasClosureRef(targetID) ||
			hasClosureRef(baseRevID) ||
			hasAnyClosureRef(extraRelTargets[propRevID]) ||
			hasAnyClosureRef(extraRelTargets[propID])
		if hasParsed && !refsClosure {
			refsClosure = hasAnyClosureRef(parsed.EvidenceRefs) || hasAnyClosureRef(parsed.SourceCohortRefs)
		}

		targetsOutside := false
		resolvedScope := false

		if hasParsed && len(parsed.Payload.Value) > 0 {
			pKind := parsed.Payload.Kind
			if pKind == "" {
				pKind = targetKind
			}
			switch pKind {
			case "atom":
				var val govAtomProposalJSON
				if json.Unmarshal(parsed.Payload.Value, &val) == nil {
					if !refsClosure && hasAnyClosureRef(val.MergedRevisionRefs) {
						refsClosure = true
					}
					checkAtomDraft := func(d *govAtomDraftJSON) {
						if d == nil {
							return
						}
						sc := d.Scope.toMaintScopeInfo()
						if sc.kind != "" {
							resolvedScope = true
							if sc.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
								refsClosure = true
							} else {
								targetsOutside = true
							}
						}
						if !refsClosure && (hasAnyClosureRef(d.SourceObservationRefs) ||
							hasAnyClosureRef(d.EvidenceRefs) ||
							hasAnyClosureRef(d.SupersedesRevisionRefs) ||
							hasAnyClosureRef(d.SupportsRevisionRefs) ||
							hasAnyClosureRef(d.ContradictsRevisionRefs) ||
							hasAnyClosureRef(d.Value.CriticalRevisionRefs)) {
							refsClosure = true
						}
					}
					checkAtomDraft(val.Draft)
					for i := range val.Drafts {
						checkAtomDraft(&val.Drafts[i])
					}
					if !targetsOutside {
						for _, mref := range val.MergedRevisionRefs {
							if msc, ok := atomScopeByRev[mref]; ok && !msc.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
								targetsOutside = true
								resolvedScope = true
								break
							}
						}
					}
					if !resolvedScope && baseRevID != "" {
						if bsc, ok := atomScopeByRev[baseRevID]; ok {
							resolvedScope = true
							targetsOutside = !bsc.isLocalToRepo(repoStr, repoWorktrees, repoTasks)
						}
					}
				}

			case "procedure":
				var val govProcedureProposalJSON
				if json.Unmarshal(parsed.Payload.Value, &val) == nil {
					if !refsClosure && hasAnyClosureRef(val.MergedRevisionRefs) {
						refsClosure = true
					}
					if val.Draft != nil {
						sc := val.Draft.Scope.toMaintScopeInfo()
						if sc.kind != "" {
							resolvedScope = true
							if sc.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
								refsClosure = true
							} else {
								targetsOutside = true
							}
						}
						if !refsClosure && (hasAnyClosureRef(val.Draft.EvidenceRefs) ||
							hasAnyClosureRef(val.Draft.SupportRevisionRefs)) {
							refsClosure = true
						}
					} else if baseRevID != "" {
						if bsc, ok := procScopeByRev[baseRevID]; ok {
							resolvedScope = true
							targetsOutside = !bsc.isLocalToRepo(repoStr, repoWorktrees, repoTasks)
						}
					}
					if !targetsOutside {
						for _, mref := range val.MergedRevisionRefs {
							if msc, ok := procScopeByRev[mref]; ok && !msc.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
								targetsOutside = true
								resolvedScope = true
								break
							}
						}
					}
				}

			case "core_membership":
				var val govCoreMembershipPropJSON
				if json.Unmarshal(parsed.Payload.Value, &val) == nil {
					sc := val.ScopeIdentity.toMaintScopeInfo()
					if sc.kind != "" {
						resolvedScope = true
						if sc.isLocalToRepo(repoStr, repoWorktrees, repoTasks) {
							refsClosure = true
						} else {
							targetsOutside = true
						}
					}
					if !refsClosure && (hasClosureRef(val.AtomRevisionID) ||
						hasClosureRef(val.CurrentAtomRevisionID) ||
						hasClosureRef(val.ReplacementAtomRevisionID) ||
						hasClosureRef(val.LeftAtomRevisionID) ||
						hasClosureRef(val.RightAtomRevisionID)) {
						refsClosure = true
					}
				}
			}
		}

		if !resolvedScope {
			if sqlScope.kind != "" {
				targetsOutside = !sqlScope.isLocalToRepo(repoStr, repoWorktrees, repoTasks)
			} else if baseRevID != "" {
				if bsc, ok := atomScopeByRev[baseRevID]; ok {
					targetsOutside = !bsc.isLocalToRepo(repoStr, repoWorktrees, repoTasks)
				} else if bsc, ok := procScopeByRev[baseRevID]; ok {
					targetsOutside = !bsc.isLocalToRepo(repoStr, repoWorktrees, repoTasks)
				} else if bsc, ok := coreScopeByRev[baseRevID]; ok {
					targetsOutside = !bsc.isLocalToRepo(repoStr, repoWorktrees, repoTasks)
				}
			}
		}

		if refsClosure && targetsOutside {
			blockingProposals[propID] = struct{}{}
		}
		return nil
	}); err != nil {
		return 0, err
	}

	return depCount + uint32(len(blockingProposals)), nil
}

func maintCASBlobSize(dataDir, casRef string) (uint64, bool) {
	hexDigest, ok := strings.CutPrefix(casRef, "cas:")
	if !ok || len(hexDigest) != 64 {
		return 0, false
	}
	p := filepath.Join(dataDir, "cas", "blobs", hexDigest[:2], hexDigest[2:])
	var st unix.Stat_t
	if err := unix.Lstat(p, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size < 0 {
		return 0, false
	}
	return uint64(st.Size), true
}
