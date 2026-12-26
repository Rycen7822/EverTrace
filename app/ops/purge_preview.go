package ops

import (
	"context"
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

	if gen, err := govQueryRow(
		rx.Conn(),
		`SELECT deletion_generation FROM scope_purges WHERE repository_id = ?`,
		func(stmt *sqlite3.Stmt) (uint64, error) { return opsUint64(stmt.ColumnInt64(0)), nil },
		repoStr,
	); err == nil {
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

	closure, err := store.CollectRepoTaskClosure(rx, repoStr)
	if err != nil {
		return nil, err
	}

	sessCnt := countQ(`SELECT COUNT(*) FROM sessions WHERE resolved_repository_id = ? OR prospective_repository_id = ?`, repoStr, repoStr)
	evCnt := countQ(`SELECT COUNT(*) FROM source_records WHERE repository_id = ?`, repoStr)
	wsCnt := countQ(`SELECT COUNT(DISTINCT workstream_id) FROM workstreams WHERE repository_id = ?`, repoStr)
	epCnt := countQ(`SELECT COUNT(DISTINCT episode_id) FROM work_episodes WHERE repository_id = ?`, repoStr)
	recCnt := countQ(`SELECT COUNT(*) FROM recovery_bundles WHERE repository_id = ?`, repoStr)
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
		_, wtMatch := closure.Worktrees[wID]
		_, taskMatch := closure.Tasks[tID]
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
		_, wtMatch := closure.Worktrees[wID]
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
	`, repoStr)
	if err != nil {
		return nil, err
	}
	var exclCAS, sharedCAS uint32
	var reclaimBytes uint64
	hasReclaim := false
	for _, ref := range repoCAS {
		otherCnt, err := opsQuerySingleInt64(conn, `
			SELECT COUNT(*) FROM source_records WHERE cas_ref = ? AND (repository_id IS NULL OR repository_id <> ?)
		`, ref, repoStr)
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
		conn, repoStr, closure.Worktrees, closure.Tasks,
	)
	if err != nil {
		return nil, err
	}
	crossScopeCnt := uint32(len(closure.CrossScopeTasks))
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
		AffectedWorkCount:                      wsCnt + epCnt,
		AffectedAtomCount:                      atomCnt,
		AffectedProcedureCount:                 procCnt,
		AffectedResultEvidenceCount:            0,
		AffectedArtifactCount:                  0,
		AffectedRecoveryCount:                  recCnt,
		AffectedRecallDerivedCount:             0,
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

type maintGlobalDepGraph struct {
	repoStr         string
	repoWorktrees   map[string]struct{}
	repoTasks       map[string]struct{}
	repoRefSet      map[string]struct{}
	entityIDs       map[maintClosureEntity][]string
	revToEntity     map[string]maintClosureEntity
	scTargetEntity  map[string]maintClosureEntity
	directEntities  map[maintClosureEntity]struct{}
	reverseDeps     map[string][]maintClosureEntity
	atomScopeByRev  map[string]maintScopeInfo
	procScopeByRev  map[string]maintScopeInfo
	coreScopeByRev  map[string]maintScopeInfo
	extraRelTargets map[string][]string
	seeds           []maintClosureEntity
	seedSet         map[maintClosureEntity]struct{}
}

func newMaintGlobalDepGraph(
	repoStr string,
	repoWorktrees, repoTasks, repoRefSet map[string]struct{},
) *maintGlobalDepGraph {
	return &maintGlobalDepGraph{
		repoStr:         repoStr,
		repoWorktrees:   repoWorktrees,
		repoTasks:       repoTasks,
		repoRefSet:      repoRefSet,
		entityIDs:       make(map[maintClosureEntity][]string),
		revToEntity:     make(map[string]maintClosureEntity),
		scTargetEntity:  make(map[string]maintClosureEntity),
		directEntities:  make(map[maintClosureEntity]struct{}),
		reverseDeps:     make(map[string][]maintClosureEntity),
		atomScopeByRev:  make(map[string]maintScopeInfo),
		procScopeByRev:  make(map[string]maintScopeInfo),
		coreScopeByRev:  make(map[string]maintScopeInfo),
		extraRelTargets: make(map[string][]string),
		seedSet:         make(map[maintClosureEntity]struct{}),
	}
}

func (g *maintGlobalDepGraph) addSeed(ent maintClosureEntity) {
	if _, ok := g.seedSet[ent]; !ok {
		g.seedSet[ent] = struct{}{}
		g.seeds = append(g.seeds, ent)
	}
}

func (g *maintGlobalDepGraph) addDep(ent maintClosureEntity, dep string) {
	if dep == "" {
		return
	}
	if _, ok := g.repoRefSet[dep]; ok {
		g.addSeed(ent)
		return
	}
	g.reverseDeps[dep] = append(g.reverseDeps[dep], ent)
}

func (g *maintGlobalDepGraph) addPayloadRefs(ent maintClosureEntity, extracted opsPayloadRefs) {
	for _, r := range extracted.refs {
		g.addDep(ent, r.ref)
	}
}

func (g *maintGlobalDepGraph) registerEntity(
	ent maintClosureEntity,
	revID, objID string,
	scope maintScopeInfo,
	scopeByRev map[string]maintScopeInfo,
) {
	g.entityIDs[ent] = append(g.entityIDs[ent], revID, objID)
	g.revToEntity[revID] = ent
	g.revToEntity[objID] = ent
	scopeByRev[revID] = scope
	if scope.isLocalToRepo(g.repoStr, g.repoWorktrees, g.repoTasks) {
		g.directEntities[ent] = struct{}{}
		g.addSeed(ent)
	}
}

func maintCollectRepoRefSeeds(
	conn *sqlite3.Conn,
	repoStr string,
	repoWorktrees, repoTasks map[string]struct{},
) (map[string]struct{}, error) {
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
		return nil, err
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
		return nil, err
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
		return nil, err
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
		return nil, err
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
		return nil, err
	}

	if err := govForEachRow(conn, `SELECT job_id FROM capability_inventories WHERE repository_id = ?`, func(stmt *sqlite3.Stmt) error {
		addRepoRef(stmt.ColumnText(0))
		return nil
	}, repoStr); err != nil {
		return nil, err
	}

	return repoRefSet, nil
}

func (g *maintGlobalDepGraph) loadEntities(conn *sqlite3.Conn) error {
	if err := govForEachRow(conn, `
		SELECT revision_id, atom_id, COALESCE(parent_revision_id, ''), scope_kind,
		       COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, ''),
		       payload_json
		FROM atoms
	`, func(stmt *sqlite3.Stmt) error {
		revID, atomID, parentRev := stmt.ColumnText(0), stmt.ColumnText(1), stmt.ColumnText(2)
		scope := maintScopeInfo{
			kind: stmt.ColumnText(3), repoID: stmt.ColumnText(4),
			wtID: stmt.ColumnText(5), taskID: stmt.ColumnText(6),
		}
		ent := maintClosureEntity{kind: maintEntityAtom, id: atomID}
		g.registerEntity(ent, revID, atomID, scope, g.atomScopeByRev)
		g.addDep(ent, parentRev)
		if extracted, ok := opsExtractPayloadRefs("atom", "", stmt.ColumnText(7), false); ok {
			g.addDep(ent, extracted.parentRevID)
			g.addPayloadRefs(ent, extracted)
		}
		return nil
	}); err != nil {
		return err
	}

	if err := govForEachRow(conn, `
		SELECT revision_id, procedure_id, scope_kind,
		       COALESCE(repository_id, ''), COALESCE(worktree_id, ''), payload_json
		FROM procedures
	`, func(stmt *sqlite3.Stmt) error {
		revID, procID := stmt.ColumnText(0), stmt.ColumnText(1)
		scope := maintScopeInfo{kind: stmt.ColumnText(2), repoID: stmt.ColumnText(3), wtID: stmt.ColumnText(4)}
		ent := maintClosureEntity{kind: maintEntityProcedure, id: procID}
		g.registerEntity(ent, revID, procID, scope, g.procScopeByRev)
		if extracted, ok := opsExtractPayloadRefs("procedure", "", stmt.ColumnText(5), false); ok {
			g.addDep(ent, extracted.parentRevID)
			g.addPayloadRefs(ent, extracted)
		}
		return nil
	}); err != nil {
		return err
	}

	if err := govForEachRow(conn, `
		SELECT membership_revision_id, core_membership_id, scope_kind,
		       COALESCE(repository_id, ''), atom_revision_id, support_contract_ref, payload_json
		FROM core_memberships
	`, func(stmt *sqlite3.Stmt) error {
		revID, coreID := stmt.ColumnText(0), stmt.ColumnText(1)
		scope := maintScopeInfo{kind: stmt.ColumnText(2), repoID: stmt.ColumnText(3)}
		ent := maintClosureEntity{kind: maintEntityCoreMembership, id: coreID}
		g.registerEntity(ent, revID, coreID, scope, g.coreScopeByRev)
		g.addDep(ent, stmt.ColumnText(4))
		g.addDep(ent, stmt.ColumnText(5))
		if extracted, ok := opsExtractPayloadRefs("core_membership", "", stmt.ColumnText(6), false); ok {
			g.addPayloadRefs(ent, extracted)
		}
		return nil
	}); err != nil {
		return err
	}

	if err := govForEachRow(conn, `
		SELECT support_contract_revision_id, successor_ref, contract_json
		FROM support_contracts
	`, func(stmt *sqlite3.Stmt) error {
		scID, succRef := stmt.ColumnText(0), stmt.ColumnText(1)
		extracted, _ := opsExtractPayloadRefs("support_contract", "", stmt.ColumnText(2), false)
		if succRef == "" {
			succRef = extracted.successorRef
		}
		targetEnt, ok := g.revToEntity[succRef]
		if !ok {
			targetEnt = maintClosureEntity{kind: maintEntitySupportContract, id: scID}
		}
		g.scTargetEntity[scID] = targetEnt
		g.entityIDs[targetEnt] = append(g.entityIDs[targetEnt], scID)
		g.addPayloadRefs(targetEnt, extracted)
		return nil
	}); err != nil {
		return err
	}

	return govForEachRow(conn, `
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
		srcID, dstID := stmt.ColumnText(1), stmt.ColumnText(2)
		if srcID == "" || dstID == "" {
			return nil
		}
		if ent, ok := g.revToEntity[srcID]; ok {
			g.addDep(ent, dstID)
		} else if ent, ok := g.scTargetEntity[srcID]; ok {
			g.addDep(ent, dstID)
		} else {
			g.extraRelTargets[srcID] = append(g.extraRelTargets[srcID], dstID)
		}
		return nil
	})
}

func (g *maintGlobalDepGraph) propagateClosure() (map[string]struct{}, uint32) {
	closureIDs := make(map[string]struct{}, len(g.repoRefSet)+len(g.seeds)*2)
	for ref := range g.repoRefSet {
		closureIDs[ref] = struct{}{}
	}
	visited := make(map[maintClosureEntity]struct{}, len(g.seeds))
	queue := append([]maintClosureEntity(nil), g.seeds...)
	for len(queue) > 0 {
		ent := queue[0]
		queue = queue[1:]
		if _, seen := visited[ent]; seen {
			continue
		}
		visited[ent] = struct{}{}
		for _, id := range g.entityIDs[ent] {
			if id == "" {
				continue
			}
			if _, exists := closureIDs[id]; !exists {
				closureIDs[id] = struct{}{}
				for _, dependent := range g.reverseDeps[id] {
					if _, depSeen := visited[dependent]; !depSeen {
						queue = append(queue, dependent)
					}
				}
			}
		}
	}
	var depCount uint32
	for ent := range visited {
		if _, isDirect := g.directEntities[ent]; !isDirect {
			depCount++
		}
	}
	return closureIDs, depCount
}

func (g *maintGlobalDepGraph) countBlockingProposals(
	conn *sqlite3.Conn,
	closureIDs map[string]struct{},
) (uint32, error) {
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
	err := govForEachRow(conn, `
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
			kind: stmt.ColumnText(6), repoID: stmt.ColumnText(7),
			wtID: stmt.ColumnText(8), taskID: stmt.ColumnText(9),
		}

		extracted, hasParsed := opsExtractPayloadRefs("proposal", targetKind, stmt.ColumnText(10), false)
		if hasParsed {
			if targetID == "" {
				targetID = extracted.proposalTargetID
			}
			if baseRevID == "" {
				baseRevID = extracted.proposalBaseRev
			}
		}

		refsClosure := hasClosureRef(targetID) ||
			hasClosureRef(baseRevID) ||
			hasAnyClosureRef(g.extraRelTargets[propRevID]) ||
			hasAnyClosureRef(g.extraRelTargets[propID])
		targetsOutside := false
		resolvedScope := false

		if hasParsed {
			for _, r := range extracted.refs {
				if hasClosureRef(r.ref) {
					refsClosure = true
					break
				}
			}
			for _, sc := range extracted.scopes {
				if sc.maintScope.kind != "" {
					resolvedScope = true
					if sc.maintScope.isLocalToRepo(g.repoStr, g.repoWorktrees, g.repoTasks) {
						refsClosure = true
					} else {
						targetsOutside = true
					}
				}
			}

			var revScopeMap map[string]maintScopeInfo
			switch extracted.proposalSubKind {
			case "atom":
				revScopeMap = g.atomScopeByRev
			case "procedure":
				revScopeMap = g.procScopeByRev
			}
			if revScopeMap != nil {
				if !targetsOutside {
					for _, mref := range extracted.mergedRevRefs {
						if msc, ok := revScopeMap[mref]; ok && !msc.isLocalToRepo(g.repoStr, g.repoWorktrees, g.repoTasks) {
							targetsOutside = true
							resolvedScope = true
							break
						}
					}
				}
				checkBase := (!resolvedScope && extracted.proposalSubKind == "atom") ||
					(!extracted.proposalHasDraft && extracted.proposalSubKind == "procedure")
				if checkBase && baseRevID != "" {
					if bsc, ok := revScopeMap[baseRevID]; ok {
						resolvedScope = true
						targetsOutside = !bsc.isLocalToRepo(g.repoStr, g.repoWorktrees, g.repoTasks)
					}
				}
			}
		}

		if !resolvedScope {
			if sqlScope.kind != "" {
				targetsOutside = !sqlScope.isLocalToRepo(g.repoStr, g.repoWorktrees, g.repoTasks)
			} else if baseRevID != "" {
				for _, m := range []map[string]maintScopeInfo{g.atomScopeByRev, g.procScopeByRev, g.coreScopeByRev} {
					if bsc, ok := m[baseRevID]; ok {
						targetsOutside = !bsc.isLocalToRepo(g.repoStr, g.repoWorktrees, g.repoTasks)
						break
					}
				}
			}
		}

		if refsClosure && targetsOutside {
			blockingProposals[propID] = struct{}{}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return uint32(len(blockingProposals)), nil
}

func maintCountRepoDerivedGlobalDeps(
	conn *sqlite3.Conn, repoStr string, repoWorktrees, repoTasks map[string]struct{},
) (uint32, error) {
	repoRefSet, err := maintCollectRepoRefSeeds(conn, repoStr, repoWorktrees, repoTasks)
	if err != nil {
		return 0, err
	}
	g := newMaintGlobalDepGraph(repoStr, repoWorktrees, repoTasks, repoRefSet)
	if err := g.loadEntities(conn); err != nil {
		return 0, err
	}
	closureIDs, depCount := g.propagateClosure()
	blockingCnt, err := g.countBlockingProposals(conn, closureIDs)
	if err != nil {
		return 0, err
	}
	return depCount + blockingCnt, nil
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
