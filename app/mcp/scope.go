package mcp

import (
	"evertrace/core/model"
	"evertrace/edge/wire"
	"evertrace/memory/search"
	"evertrace/storage/store"
)

type QueryAnchor struct {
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

func (a QueryAnchor) ToSearchAnchor() search.QueryAnchor {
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
		ExecutionLaneID:   clonePtr(a.ExecutionLaneID),
		TaskID:            clonePtr(a.TaskID),
		WorkstreamID:      clonePtr(a.WorkstreamID),
		EpisodeRevisionID: clonePtr(a.EpisodeRevisionID),
		RepositoryID:      clonePtr(a.RepositoryID),
		WorktreeID:        clonePtr(a.WorktreeID),
	}
}

func ScopeLabel(ws wire.PublicWorkspace, anchor *QueryAnchor) string {
	switch ws.Kind {
	case wire.WorkspaceRepository, wire.WorkspaceWorktree:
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
	if ws.Kind == wire.WorkspacePathHint {
		return ws.Canonical()
	}
	return wire.DefaultWorkspace
}

// ResolveQueryAnchor resolves the SQLite execution/workspace anchor; unresolved or ambiguous matches fail closed returning (nil, nil).
func ResolveQueryAnchor(
	rx *store.ReadTx,
	binding ResolvedScope,
	clientCwd string,
	standaloneSearch bool,
) (*QueryAnchor, error) {
	if rx == nil || !wire.ValidLexicalAbsolutePath(clientCwd) {
		return nil, nil
	}

	switch {
	case binding.Anchor != nil && (binding.Mechanism == ScopeExactClaim || binding.Mechanism == ScopeConnectionScoped):
		if err := binding.Anchor.Validate(); err != nil {
			return nil, nil
		}
		effectiveCwd := binding.EffectiveCwd(clientCwd)
		if !wire.ValidLexicalAbsolutePath(effectiveCwd) {
			return nil, nil
		}
		var active *QueryAnchor
		cwdMatch, err := resolveCwdAnchor(rx, effectiveCwd)
		if err != nil {
			return nil, err
		}
		if cwdMatch != nil {
			cwdMatch.SessionID = binding.Anchor.SessionID
			active = cwdMatch
		}
		if active != nil {
			return selectWorkspaceShard(rx, active, binding.Workspace)
		}
		if standaloneSearch || binding.Workspace.Kind != wire.WorkspaceActive {
			return resolveExplicitAnchor(rx, binding.Workspace)
		}
		return nil, nil

	case binding.Anchor == nil && binding.Mechanism == ScopeCwdOnly && binding.Workspace.Kind == wire.WorkspaceActive:
		return resolveCwdAnchor(rx, clientCwd)

	case binding.Anchor == nil && binding.Mechanism == ScopeExplicit:
		return resolveExplicitAnchor(rx, binding.Workspace)

	default:
		return nil, nil
	}
}

func selectWorkspaceShard(rx *store.ReadTx, active *QueryAnchor, ws wire.PublicWorkspace) (*QueryAnchor, error) {
	if ws.Kind == wire.WorkspaceActive {
		return active, nil
	}
	shard, err := resolveExplicitAnchor(rx, ws)
	if err != nil || shard == nil {
		return nil, err
	}
	out := *active
	out.RepositoryID = clonePtr(shard.RepositoryID)
	out.WorktreeID = clonePtr(shard.WorktreeID)
	return &out, nil
}

func resolveExplicitAnchor(rx *store.ReadTx, ws wire.PublicWorkspace) (*QueryAnchor, error) {
	switch ws.Kind {
	case wire.WorkspaceActive:
		return nil, nil
	case wire.WorkspacePathHint:
		return resolveCwdAnchor(rx, ws.Value)
	case wire.WorkspaceRepository:
		repoID, err := model.ParseRepositoryID(ws.Value)
		if err != nil {
			return nil, nil
		}
		ok, err := repositoryExists(rx, repoID)
		if err != nil || !ok {
			return nil, err
		}
		return &QueryAnchor{
			Mechanism:    ScopeExplicit,
			RepositoryID: &repoID,
			CwdOnly:      false,
		}, nil
	case wire.WorkspaceWorktree:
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
		return &QueryAnchor{
			Mechanism:    ScopeExplicit,
			RepositoryID: &repoID,
			WorktreeID:   &wtID,
			CwdOnly:      false,
		}, nil
	default:
		return nil, nil
	}
}

func resolveCwdAnchor(rx *store.ReadTx, rawCwd string) (*QueryAnchor, error) {
	normCwd, ok := wire.NormalizeLexicalAbsolute(rawCwd)
	if !ok {
		return nil, nil
	}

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
		normWt, validPath := wire.NormalizeLexicalAbsolute(wtPathRaw)
		if !validPath || !wire.PathHasPrefix(normCwd, normWt) {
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
		return &QueryAnchor{
			Mechanism:    ScopeCwdOnly,
			RepositoryID: &repoID,
			WorktreeID:   &wtID,
			CwdOnly:      true,
		}, nil
	}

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
		normRepo, validPath := wire.NormalizeLexicalAbsolute(repoPathRaw)
		if !validPath || !wire.PathHasPrefix(normCwd, normRepo) {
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
	return &QueryAnchor{
		Mechanism:    ScopeCwdOnly,
		RepositoryID: &repoID,
		CwdOnly:      true,
	}, nil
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

func equalPtr[T comparable](a, b *T) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
