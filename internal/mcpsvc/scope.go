package mcpsvc

import (
	"encoding/json"
	"slices"

	"evertrace/internal/hostwire/codex"
	"evertrace/internal/model"
	"evertrace/internal/search"
	"evertrace/internal/store"
)

// McpQueryAnchor is the resolved execution/workspace scope anchor derived from
// a validated ResolvedScope and unified SQLite state.
type McpQueryAnchor struct {
	Mechanism         ScopeMechanism
	SessionID         string
	TurnID            string
	ExecutionLaneID   *model.ExecutionLaneID
	TaskID            *model.TaskID
	WorkstreamID      *model.WorkstreamID
	EpisodeID         *model.WorkEpisodeID
	EpisodeRevisionID *model.RevisionID
	RepositoryID      *model.RepositoryID
	WorktreeID        *model.WorktreeID
	CwdOnly           bool
}

// ToSearchAnchor converts McpQueryAnchor to internal/search.QueryAnchor.
func (a McpQueryAnchor) ToSearchAnchor() search.QueryAnchor {
	var strength search.BindingStrength
	if a.CwdOnly {
		strength = search.BindingCwdOnly
	} else {
		switch a.Mechanism {
		case ScopeExactClaim:
			strength = search.BindingExactClaim
		case ScopeConnectionScoped:
			strength = search.BindingConnectionScoped
		case ScopeCwdOnly:
			strength = search.BindingCwdOnly
		default:
			strength = search.BindingUnresolved
		}
	}
	return search.QueryAnchor{
		Strength:          strength,
		SessionID:         a.SessionID,
		ExecutionLaneID:   cloneExecLanePtr(a.ExecutionLaneID),
		TaskID:            cloneTaskIDPtr(a.TaskID),
		WorkstreamID:      cloneWorkstreamIDPtr(a.WorkstreamID),
		EpisodeRevisionID: cloneRevIDPtr(a.EpisodeRevisionID),
		RepositoryID:      cloneRepoIDPtr(a.RepositoryID),
		WorktreeID:        cloneWorktreeIDPtr(a.WorktreeID),
	}
}

// ScopeLabel formats the canonical scope string exposed in McpResultEnvelope.Scope.
func ScopeLabel(ws codex.PublicWorkspace, anchor *McpQueryAnchor) string {
	switch ws.Kind {
	case codex.WorkspaceRepository, codex.WorkspaceWorktree:
		return ws.Value
	}
	if anchor != nil {
		if anchor.WorktreeID != nil {
			return anchor.WorktreeID.String()
		}
		if anchor.RepositoryID != nil {
			return anchor.RepositoryID.String()
		}
		if anchor.TaskID != nil {
			return anchor.TaskID.String()
		}
	}
	if ws.Kind == codex.WorkspacePathHint {
		return ws.Canonical()
	}
	return codex.DefaultWorkspace
}

// ResolveQueryAnchor resolves an McpQueryAnchor from unified SQLite tables:
//   - ExactClaim / ConnectionScoped: active lane -> workstream -> task -> open episode,
//     falling back to cwdAnchor(effective_cwd) (where bound_cwd applies ONLY to ExactClaim!),
//     and falling back to explicitAnchor when standaloneSearch || workspace != @active (a2f9b523).
//   - CwdOnly (@active): cwdAnchor(client_cwd).
//   - Explicit (repo:/wt:/path_hint:/bare abs path): explicitAnchor(workspace).
//
// Ambiguous (multiple matching) active rows always fail closed returning (nil, nil).
func ResolveQueryAnchor(
	rx *store.ReadTx,
	binding ResolvedScope,
	clientCwd string,
	standaloneSearch bool,
) (*McpQueryAnchor, error) {
	if rx == nil || !codex.ValidLexicalAbsolutePath(clientCwd) {
		return nil, nil
	}

	switch {
	case binding.Anchor != nil && (binding.Mechanism == ScopeExactClaim || binding.Mechanism == ScopeConnectionScoped):
		if err := binding.Anchor.Validate(); err != nil {
			return nil, nil
		}
		effectiveCwd := binding.EffectiveCwd(clientCwd)
		if !codex.ValidLexicalAbsolutePath(effectiveCwd) {
			return nil, nil
		}
		active, err := resolveExactAnchor(rx, *binding.Anchor, binding.Mechanism)
		if err != nil {
			return nil, err
		}
		if active == nil {
			cwdMatch, err := resolveCwdAnchor(rx, effectiveCwd)
			if err != nil {
				return nil, err
			}
			if cwdMatch != nil {
				cwdMatch.SessionID = binding.Anchor.SessionID
				active = cwdMatch
			}
		}
		if active != nil {
			return selectWorkspaceShard(rx, active, binding.Workspace)
		}
		// Commit a2f9b523: fall back to explicit workspace whenever standaloneSearch OR
		// workspace != @active (enabling repo-scoped `add` with bare `/abs/path` or `repo:<id>`).
		if standaloneSearch || binding.Workspace.Kind != codex.WorkspaceActive {
			return resolveExplicitAnchor(rx, binding.Workspace)
		}
		return nil, nil

	case binding.Anchor == nil && binding.Mechanism == ScopeCwdOnly && binding.Workspace.Kind == codex.WorkspaceActive:
		return resolveCwdAnchor(rx, clientCwd)

	case binding.Anchor == nil && binding.Mechanism == ScopeExplicit:
		return resolveExplicitAnchor(rx, binding.Workspace)

	default:
		return nil, nil
	}
}

func selectWorkspaceShard(rx *store.ReadTx, active *McpQueryAnchor, ws codex.PublicWorkspace) (*McpQueryAnchor, error) {
	if ws.Kind == codex.WorkspaceActive {
		return active, nil
	}
	shard, err := resolveExplicitAnchor(rx, ws)
	if err != nil || shard == nil {
		return nil, err
	}
	out := *active
	out.RepositoryID = cloneRepoIDPtr(shard.RepositoryID)
	out.WorktreeID = cloneWorktreeIDPtr(shard.WorktreeID)
	return &out, nil
}

func resolveExplicitAnchor(rx *store.ReadTx, ws codex.PublicWorkspace) (*McpQueryAnchor, error) {
	switch ws.Kind {
	case codex.WorkspaceActive:
		return nil, nil
	case codex.WorkspacePathHint:
		return resolveCwdAnchor(rx, ws.Value)
	case codex.WorkspaceRepository:
		repoID, err := model.ParseRepositoryID(ws.Value)
		if err != nil {
			return nil, nil
		}
		ok, err := repositoryExists(rx, repoID)
		if err != nil || !ok {
			return nil, err
		}
		return &McpQueryAnchor{
			Mechanism:    ScopeExplicit,
			RepositoryID: &repoID,
			CwdOnly:      false,
		}, nil
	case codex.WorkspaceWorktree:
		wtID, err := model.ParseWorktreeID(ws.Value)
		if err != nil {
			return nil, nil
		}
		wt, ok, err := findActiveWorktree(rx, wtID)
		if err != nil || !ok {
			return nil, err
		}
		repoID, err := model.ParseRepositoryID(wt.RepositoryID)
		if err != nil {
			return nil, nil
		}
		repoOK, err := repositoryExists(rx, repoID)
		if err != nil || !repoOK {
			return nil, err
		}
		return &McpQueryAnchor{
			Mechanism:    ScopeExplicit,
			RepositoryID: &repoID,
			WorktreeID:   &wtID,
			CwdOnly:      false,
		}, nil
	default:
		return nil, nil
	}
}

type lanePayload struct {
	ExecutionLaneID model.ExecutionLaneID `json:"execution_lane_id"`
	HostSessionID   string                `json:"host_session_id"`
	AgentID         string                `json:"agent_id"`
	Status          string                `json:"status"`
}

type workstreamPayload struct {
	WorkstreamID     model.WorkstreamID      `json:"workstream_id"`
	TaskID           model.TaskID            `json:"task_id"`
	Status           string                  `json:"status"`
	RepositoryID     *model.RepositoryID     `json:"repository_instance_id,omitempty"`
	WorktreeID       *model.WorktreeID       `json:"active_worktree_instance_id,omitempty"`
	ExecutionLaneIDs []model.ExecutionLaneID `json:"execution_lane_ids,omitempty"`
	ActiveEpisodeID  *model.WorkEpisodeID    `json:"active_episode_id,omitempty"`
}

func resolveExactAnchor(rx *store.ReadTx, anchor codex.BindingAnchor, mechanism ScopeMechanism) (*McpQueryAnchor, error) {
	// 1. Unique active execution lane matching (host_session_id, optional agent_id).
	lane, ok, err := findUniqueActiveLane(rx, anchor.SessionID, anchor.AgentID)
	if err != nil || !ok {
		return nil, err
	}

	// 2. Unique active current workstream containing lane.ExecutionLaneID.
	ws, ok, err := findUniqueActiveWorkstream(rx, lane.ExecutionLaneID)
	if err != nil || !ok {
		return nil, err
	}

	// 3. Unique active current task matching ws.TaskID.
	taskOK, err := activeTaskExists(rx, ws.TaskID)
	if err != nil || !taskOK {
		return nil, err
	}

	// 4. Current open work_episode matching ws.ActiveEpisodeID (never revive closed episode!).
	if ws.ActiveEpisodeID == nil {
		return nil, nil
	}
	ep, ok, err := findCurrentEpisode(rx, *ws.ActiveEpisodeID)
	if err != nil || !ok {
		return nil, err
	}
	if ep.LifecycleStatus != model.EpisodeOpen ||
		ep.TaskID != ws.TaskID ||
		ep.WorkstreamID != ws.WorkstreamID ||
		!slices.Contains(ep.ExecutionLaneIDs, lane.ExecutionLaneID) ||
		!slices.Contains(ep.SessionIDs, anchor.SessionID) ||
		!equalRepoIDPtr(ep.RepositoryInstanceID, ws.RepositoryID) ||
		!equalWorktreeIDPtr(ep.WorktreeInstanceID, ws.WorktreeID) {
		return nil, nil
	}

	// 5. Verify referenced repository & active worktree exist consistently.
	if ws.RepositoryID != nil {
		repoOK, err := repositoryExists(rx, *ws.RepositoryID)
		if err != nil || !repoOK {
			return nil, err
		}
	}
	if ws.WorktreeID != nil {
		wt, wtOK, err := findActiveWorktree(rx, *ws.WorktreeID)
		if err != nil || !wtOK {
			return nil, err
		}
		if ws.RepositoryID == nil || wt.RepositoryID != ws.RepositoryID.String() {
			return nil, nil
		}
	}

	laneID := lane.ExecutionLaneID
	taskID := ws.TaskID
	wsID := ws.WorkstreamID
	epID := ep.EpisodeID
	epRev := ep.RevisionID
	return &McpQueryAnchor{
		Mechanism:         mechanism,
		SessionID:         anchor.SessionID,
		TurnID:            anchor.TurnID,
		ExecutionLaneID:   &laneID,
		TaskID:            &taskID,
		WorkstreamID:      &wsID,
		EpisodeID:         &epID,
		EpisodeRevisionID: &epRev,
		RepositoryID:      cloneRepoIDPtr(ws.RepositoryID),
		WorktreeID:        cloneWorktreeIDPtr(ws.WorktreeID),
		CwdOnly:           false,
	}, nil
}

func resolveCwdAnchor(rx *store.ReadTx, rawCwd string) (*McpQueryAnchor, error) {
	normCwd, ok := codex.NormalizeLexicalAbsolute(rawCwd)
	if !ok {
		return nil, nil
	}

	// 1. Check active current worktrees matching component-wise path prefix.
	wtStmt, _, err := rx.Conn().Prepare(`
		SELECT worktree_id, repository_id, current_path
		FROM worktrees
		WHERE is_current = 1 AND lifecycle = 'active' AND current_path IS NOT NULL
	`)
	if err != nil {
		return nil, err
	}
	var matchedWTs []struct {
		wtID   model.WorktreeID
		repoID model.RepositoryID
	}
	for wtStmt.Step() {
		wtRaw := wtStmt.ColumnText(0)
		repoRaw := wtStmt.ColumnText(1)
		wtPathRaw := wtStmt.ColumnText(2)
		normWt, validPath := codex.NormalizeLexicalAbsolute(wtPathRaw)
		if !validPath || !codex.PathHasPrefix(normCwd, normWt) {
			continue
		}
		wtID, errW := model.ParseWorktreeID(wtRaw)
		repoID, errR := model.ParseRepositoryID(repoRaw)
		if errW != nil || errR != nil {
			continue
		}
		matchedWTs = append(matchedWTs, struct {
			wtID   model.WorktreeID
			repoID model.RepositoryID
		}{wtID: wtID, repoID: repoID})
		if len(matchedWTs) > 1 {
			break
		}
	}
	wtErr := wtStmt.Err()
	wtStmt.Close()
	if wtErr != nil {
		return nil, wtErr
	}
	if len(matchedWTs) > 1 {
		return nil, nil
	}
	if len(matchedWTs) == 1 {
		repoOK, err := repositoryExists(rx, matchedWTs[0].repoID)
		if err != nil || !repoOK {
			return nil, err
		}
		repoID := matchedWTs[0].repoID
		wtID := matchedWTs[0].wtID
		return &McpQueryAnchor{
			Mechanism:    ScopeCwdOnly,
			RepositoryID: &repoID,
			WorktreeID:   &wtID,
			CwdOnly:      true,
		}, nil
	}

	// 2. Fall back to unique repository matching component-wise path prefix.
	repoStmt, _, err := rx.Conn().Prepare(`
		SELECT repository_id, current_path
		FROM repositories
	`)
	if err != nil {
		return nil, err
	}
	var matchedRepos []model.RepositoryID
	for repoStmt.Step() {
		repoRaw := repoStmt.ColumnText(0)
		repoPathRaw := repoStmt.ColumnText(1)
		normRepo, validPath := codex.NormalizeLexicalAbsolute(repoPathRaw)
		if !validPath || !codex.PathHasPrefix(normCwd, normRepo) {
			continue
		}
		repoID, errR := model.ParseRepositoryID(repoRaw)
		if errR != nil {
			continue
		}
		matchedRepos = append(matchedRepos, repoID)
		if len(matchedRepos) > 1 {
			break
		}
	}
	repoErr := repoStmt.Err()
	repoStmt.Close()
	if repoErr != nil {
		return nil, repoErr
	}
	if len(matchedRepos) != 1 {
		return nil, nil
	}
	repoID := matchedRepos[0]
	return &McpQueryAnchor{
		Mechanism:    ScopeCwdOnly,
		RepositoryID: &repoID,
		CwdOnly:      true,
	}, nil
}

func findUniqueActiveLane(rx *store.ReadTx, sessionID string, agentID *string) (lanePayload, bool, error) {
	stmt, _, err := rx.Conn().Prepare(`
		SELECT execution_lane_id, lane_json
		FROM capture_lanes
		WHERE status = 'active'
	`)
	if err != nil {
		return lanePayload{}, false, err
	}
	defer stmt.Close()

	var matched lanePayload
	count := 0
	for stmt.Step() {
		var lp lanePayload
		if err := json.Unmarshal([]byte(stmt.ColumnText(1)), &lp); err != nil {
			continue
		}
		if lp.ExecutionLaneID == "" {
			lp.ExecutionLaneID = model.ExecutionLaneID(stmt.ColumnText(0))
		}
		if lp.HostSessionID != sessionID {
			continue
		}
		if agentID != nil && lp.AgentID != *agentID {
			continue
		}
		if lp.Status != "" && lp.Status != "active" {
			continue
		}
		count++
		if count > 1 {
			return lanePayload{}, false, nil
		}
		matched = lp
	}
	if err := stmt.Err(); err != nil {
		return lanePayload{}, false, err
	}
	return matched, count == 1, nil
}

func findUniqueActiveWorkstream(rx *store.ReadTx, laneID model.ExecutionLaneID) (workstreamPayload, bool, error) {
	stmt, _, err := rx.Conn().Prepare(`
		SELECT workstream_id, task_id, repository_id, worktree_id, status, payload_json
		FROM workstreams
		WHERE is_current = 1 AND status = 'active'
	`)
	if err != nil {
		return workstreamPayload{}, false, err
	}
	defer stmt.Close()

	var matched workstreamPayload
	count := 0
	for stmt.Step() {
		var wp workstreamPayload
		raw := stmt.ColumnText(5)
		if raw != "" {
			if err := json.Unmarshal([]byte(raw), &wp); err != nil {
				continue
			}
		}
		if wp.WorkstreamID == "" {
			wp.WorkstreamID = model.WorkstreamID(stmt.ColumnText(0))
		}
		if wp.TaskID == "" {
			wp.TaskID = model.TaskID(stmt.ColumnText(1))
		}
		if wp.RepositoryID == nil && stmt.ColumnType(2) != 5 {
			id := model.RepositoryID(stmt.ColumnText(2))
			wp.RepositoryID = &id
		}
		if wp.WorktreeID == nil && stmt.ColumnType(3) != 5 {
			id := model.WorktreeID(stmt.ColumnText(3))
			wp.WorktreeID = &id
		}
		if !slices.Contains(wp.ExecutionLaneIDs, laneID) {
			continue
		}
		count++
		if count > 1 {
			return workstreamPayload{}, false, nil
		}
		matched = wp
	}
	if err := stmt.Err(); err != nil {
		return workstreamPayload{}, false, err
	}
	return matched, count == 1, nil
}

func activeTaskExists(rx *store.ReadTx, taskID model.TaskID) (bool, error) {
	t, err := rx.GetCurrentTask(taskID.String())
	if err != nil {
		if err == store.ErrNotFound {
			return false, nil
		}
		return false, err
	}
	return t.Lifecycle == "active", nil
}

func findCurrentEpisode(rx *store.ReadTx, episodeID model.WorkEpisodeID) (model.WorkEpisode, bool, error) {
	stmt, _, err := rx.Conn().Prepare(`
		SELECT payload_json
		FROM work_episodes
		WHERE episode_id = ? AND is_current = 1
	`)
	if err != nil {
		return model.WorkEpisode{}, false, err
	}
	defer stmt.Close()
	stmt.BindText(1, episodeID.String())

	var matched model.WorkEpisode
	count := 0
	for stmt.Step() {
		var ep model.WorkEpisode
		if err := json.Unmarshal([]byte(stmt.ColumnText(0)), &ep); err != nil {
			continue
		}
		count++
		if count > 1 {
			return model.WorkEpisode{}, false, nil
		}
		matched = ep
	}
	if err := stmt.Err(); err != nil {
		return model.WorkEpisode{}, false, err
	}
	return matched, count == 1, nil
}

func repositoryExists(rx *store.ReadTx, repoID model.RepositoryID) (bool, error) {
	_, err := rx.GetRepository(repoID.String())
	if err != nil {
		if err == store.ErrNotFound {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func findActiveWorktree(rx *store.ReadTx, wtID model.WorktreeID) (*store.Worktree, bool, error) {
	wt, err := rx.GetCurrentWorktree(wtID.String())
	if err != nil {
		if err == store.ErrNotFound {
			return nil, false, nil
		}
		return nil, false, err
	}
	if wt.Lifecycle != "active" {
		return nil, false, nil
	}
	return wt, true, nil
}

func equalRepoIDPtr(a, b *model.RepositoryID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func equalWorktreeIDPtr(a, b *model.WorktreeID) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func cloneExecLanePtr(p *model.ExecutionLaneID) *model.ExecutionLaneID {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneTaskIDPtr(p *model.TaskID) *model.TaskID {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneWorkstreamIDPtr(p *model.WorkstreamID) *model.WorkstreamID {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneRevIDPtr(p *model.RevisionID) *model.RevisionID {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneRepoIDPtr(p *model.RepositoryID) *model.RepositoryID {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func cloneWorktreeIDPtr(p *model.WorktreeID) *model.WorktreeID {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
