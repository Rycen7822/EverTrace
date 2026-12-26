package mcp

import (
	"evertrace/core/model"
	"evertrace/edge/wire"
	"evertrace/memory/search"
	"evertrace/storage/store"
	"github.com/ncruces/go-sqlite3"
)

type QueryAnchor struct {
	Mechanism    ScopeMechanism
	SessionID    string
	RepositoryID *model.RepositoryID
	WorktreeID   *model.WorktreeID
	CwdOnly      bool
}

func (a QueryAnchor) ToSearchAnchor() search.QueryAnchor {
	var strength search.BindingStrength
	if a.CwdOnly {
		strength = search.BindingCwdOnly
	} else {
		switch a.Mechanism {
		case ScopeExactClaim:
			strength = search.BindingExactClaim
		case ScopeCwdOnly:
			strength = search.BindingCwdOnly
		default:
			strength = search.BindingUnresolved
		}
	}
	return search.QueryAnchor{
		Strength:     strength,
		SessionID:    a.SessionID,
		RepositoryID: clonePtr(a.RepositoryID),
		WorktreeID:   clonePtr(a.WorktreeID),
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
	case binding.Anchor != nil && binding.Mechanism == ScopeExactClaim:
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

func scanUniquePathMatch[T any](
	rx *store.ReadTx,
	query string,
	normCwd string,
	pathCol int,
	parse func(stmt *sqlite3.Stmt) (T, bool),
) (match T, found, ambiguous bool, err error) {
	stmt, _, err := rx.Conn().Prepare(query)
	if err != nil {
		return match, false, false, err
	}
	defer stmt.Close()
	for stmt.Step() {
		normPath, valid := wire.NormalizeLexicalAbsolute(stmt.ColumnText(pathCol))
		if !valid || !wire.PathHasPrefix(normCwd, normPath) {
			continue
		}
		v, ok := parse(stmt)
		if !ok {
			continue
		}
		if found {
			return match, false, true, stmt.Err()
		}
		match = v
		found = true
	}
	return match, found, false, stmt.Err()
}

func resolveCwdAnchor(rx *store.ReadTx, rawCwd string) (*QueryAnchor, error) {
	normCwd, ok := wire.NormalizeLexicalAbsolute(rawCwd)
	if !ok {
		return nil, nil
	}

	type wtMatch struct {
		wtID   model.WorktreeID
		repoID model.RepositoryID
	}
	wt, found, ambiguous, err := scanUniquePathMatch(
		rx,
		`SELECT worktree_id, repository_id, current_path
		 FROM worktrees
		 WHERE is_current = 1 AND lifecycle = 'active' AND current_path IS NOT NULL`,
		normCwd,
		2,
		func(stmt *sqlite3.Stmt) (wtMatch, bool) {
			wtID, errW := model.ParseWorktreeID(stmt.ColumnText(0))
			repoID, errR := model.ParseRepositoryID(stmt.ColumnText(1))
			return wtMatch{wtID: wtID, repoID: repoID}, errW == nil && errR == nil
		},
	)
	if err != nil || ambiguous {
		return nil, err
	}
	if found {
		repoOK, err := repositoryExists(rx, wt.repoID)
		if err != nil || !repoOK {
			return nil, err
		}
		return &QueryAnchor{
			Mechanism:    ScopeCwdOnly,
			RepositoryID: &wt.repoID,
			WorktreeID:   &wt.wtID,
			CwdOnly:      true,
		}, nil
	}

	repoID, found, ambiguous, err := scanUniquePathMatch(
		rx,
		`SELECT repository_id, current_path FROM repositories`,
		normCwd,
		1,
		func(stmt *sqlite3.Stmt) (model.RepositoryID, bool) {
			id, pErr := model.ParseRepositoryID(stmt.ColumnText(0))
			return id, pErr == nil
		},
	)
	if err != nil || ambiguous || !found {
		return nil, err
	}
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

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}
