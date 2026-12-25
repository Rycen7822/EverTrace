package importer

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"evertrace/internal/adapter"
	"evertrace/internal/model"
	"evertrace/internal/repo"
	"evertrace/internal/security"
	"evertrace/internal/store"

	"golang.org/x/sys/unix"
)

// PathStatStamp captures (dev, ino, mode, ctime, mtime) to validate cached
// workspace Git probe lookups without re-spawning git.
type PathStatStamp struct {
	Dev       uint64
	Ino       uint64
	Mode      uint32
	CtimeSec  int64
	CtimeNsec int64
	MtimeSec  int64
	MtimeNsec int64
}

func statPathStamp(path string) (PathStatStamp, bool) {
	if path == "" {
		return PathStatStamp{}, false
	}
	var st unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, path, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return PathStatStamp{}, false
	}
	return PathStatStamp{
		Dev:       st.Dev,
		Ino:       st.Ino,
		Mode:      st.Mode,
		CtimeSec:  int64(st.Ctim.Sec),
		CtimeNsec: int64(st.Ctim.Nsec),
		MtimeSec:  int64(st.Mtim.Sec),
		MtimeNsec: int64(st.Mtim.Nsec),
	}, true
}

type cachedWorkspaceLocation struct {
	location       *repo.WorkspaceGitLocation
	hintStamp      *PathStatStamp
	gitDirStamp    *PathStatStamp
	lastRefreshGen uint64
}

// WorkspaceLocationCache is a bounded (256-entry) cache of Git workspace root
// probes validated against PathStatStamp on the workspace dir and .git dir.
type WorkspaceLocationCache struct {
	maxEntries int
	entries    map[string]cachedWorkspaceLocation
}

func NewWorkspaceLocationCache(maxEntries int) *WorkspaceLocationCache {
	if maxEntries <= 0 {
		maxEntries = MaxWorkspaceLocationCache
	}
	return &WorkspaceLocationCache{
		maxEntries: maxEntries,
		entries:    make(map[string]cachedWorkspaceLocation, maxEntries),
	}
}

func (c *WorkspaceLocationCache) Lookup(ctx context.Context, workspace string, refreshGen uint64, probe repo.GitProbe) (*repo.WorkspaceGitLocation, error) {
	if workspace == "" {
		return nil, nil
	}
	curHint, hintOK := statPathStamp(workspace)
	if ent, ok := c.entries[workspace]; ok && ent.lastRefreshGen == refreshGen {
		hintMatch := (ent.hintStamp == nil && !hintOK) || (ent.hintStamp != nil && hintOK && *ent.hintStamp == curHint)
		gitMatch := true
		if ent.location != nil && ent.location.GitDir != "" {
			curGit, gitOK := statPathStamp(ent.location.GitDir)
			gitMatch = ent.gitDirStamp != nil && gitOK && *ent.gitDirStamp == curGit
		} else {
			// Verify no retroactive `.git` appeared in workspace or immediate directory.
			if _, dotGitAppeared := statPathStamp(filepath.Join(workspace, ".git")); dotGitAppeared {
				gitMatch = false
			}
		}
		if hintMatch && gitMatch {
			return ent.location, nil
		}
	}

	loc, err := probe.LocateWorkspace(ctx, workspace)
	if err != nil {
		var pErr *repo.ProbeUnavailableError
		if errors.As(err, &pErr) && pErr.Reason == repo.ReasonNonGit {
			loc = repo.WorkspaceGitLocation{}
			err = nil
		} else {
			return nil, err
		}
	}
	var locPtr *repo.WorkspaceGitLocation
	if loc.WorktreePath != "" {
		cp := loc
		locPtr = &cp
	}

	var hintPtr *PathStatStamp
	if hintOK {
		cp := curHint
		hintPtr = &cp
	}
	var gitPtr *PathStatStamp
	if locPtr != nil && locPtr.GitDir != "" {
		if gs, ok := statPathStamp(locPtr.GitDir); ok {
			gitPtr = &gs
		}
	}
	if _, exists := c.entries[workspace]; !exists && len(c.entries) >= c.maxEntries {
		clear(c.entries)
	}
	c.entries[workspace] = cachedWorkspaceLocation{
		location:       locPtr,
		hintStamp:      hintPtr,
		gitDirStamp:    gitPtr,
		lastRefreshGen: refreshGen,
	}
	return locPtr, nil
}

// RetainReadRestrictions monotonically appends matching repository IDs into
// meta.RepositoryReadRestrictions WITHOUT ever overwriting resolved_repository_id
// on a NonRepository session (T-28 retroactive `.git` / nested `.git` guard).
func RetainReadRestrictions(
	meta *SessionMetadataBlob,
	old *SessionMetadataBlob,
	workspaceHint string,
	resolvedRepoID *string,
	view *repo.RepositoryCurrentView,
	loc *repo.WorkspaceGitLocation,
) error {
	set := make(map[string]struct{})
	add := func(id string) error {
		if id == "" {
			return nil
		}
		set[id] = struct{}{}
		if len(set) > MaxRepositoryReadRestrictions {
			return ErrUnavailable
		}
		return nil
	}
	for _, id := range meta.RepositoryReadRestrictions {
		if err := add(id); err != nil {
			return err
		}
	}
	if old != nil {
		for _, id := range old.RepositoryReadRestrictions {
			if err := add(id); err != nil {
				return err
			}
		}
	}
	if resolvedRepoID != nil && *resolvedRepoID != "" {
		if err := add(*resolvedRepoID); err != nil {
			return err
		}
	}
	if view != nil {
		for _, r := range view.Repositories {
			if repoMatchesWorkspace(workspaceHint, r, loc) {
				if err := add(r.RepositoryID.String()); err != nil {
					return err
				}
			}
		}
		for _, wt := range view.Worktrees {
			for _, obs := range wt.PathHistory {
				matched := false
				if loc != nil {
					matched = obs.Path == loc.WorktreePath
				} else {
					matched = workspaceMatchesPath(workspaceHint, obs.Path)
				}
				if matched {
					if err := add(wt.RepositoryInstanceID.String()); err != nil {
						return err
					}
					break
				}
			}
		}
	}
	if len(set) == 0 {
		return nil
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	slices.Sort(out)
	meta.RepositoryReadRestrictions = out
	return nil
}

func repoMatchesWorkspace(workspaceHint string, r repo.RepositoryInstance, loc *repo.WorkspaceGitLocation) bool {
	if loc != nil {
		if r.CommonDirFilesystem != nil && *r.CommonDirFilesystem == loc.CommonDirFilesystem {
			return true
		}
		if r.CurrentPath == loc.WorktreePath {
			return true
		}
		for _, p := range r.PathHistory {
			if p.Path == loc.WorktreePath {
				return true
			}
		}
		return false
	}
	if workspaceMatchesPath(workspaceHint, r.CurrentPath) {
		return true
	}
	for _, p := range r.PathHistory {
		if workspaceMatchesPath(workspaceHint, p.Path) {
			return true
		}
	}
	return false
}

func workspaceMatchesPath(workspace, repoPath string) bool {
	if workspace == "" || repoPath == "" {
		return false
	}
	ws := filepath.Clean(workspace)
	rp := filepath.Clean(repoPath)
	if ws == rp {
		return true
	}
	// Check both containment directions so retroactive nested .git or parent .git
	// both attach read restrictions (T-28).
	if rp == "/" {
		return strings.HasPrefix(ws, "/")
	}
	return strings.HasPrefix(ws, rp+"/") || strings.HasPrefix(rp, ws+"/")
}

// ReconcileSourceRevision implements catalog.rs:2513-2525:
// preserves old.SourceRevision ONLY if fingerprint matches, file grew, or
// path moved with identical size; any truncation or same-size stat change
// rotates SourceRevision = Fingerprint (triggering SourceReplaced).
func ReconcileSourceRevision(old store.Session, cand *adapter.SessionCandidate) {
	if cand.Fingerprint == old.SourceFingerprint ||
		cand.FileID.Size > old.FileSize ||
		(cand.RelPath != old.SourcePath && cand.FileID.Size == old.FileSize) {
		cand.SourceRevision = old.SourceRevision
		return
	}
	cand.SourceRevision = cand.Fingerprint
}

// CheckSessionReadAllowed enforces full read-time authorization for a session:
//   - access_decision != revoked
//   - resolved_repository_id + ALL repository_read_restrictions pass !purged,
//     !user_disabled, !trust_revoked, and live 3-stage ReadAuthority == Trusted
//   - if workspace_hint retroactively became a Git repo (or contains a nested
//     untrusted .git), evaluates trust on the located Git worktree immediately!
func CheckSessionReadAllowed(
	ctx context.Context,
	st *store.Store,
	sess store.Session,
	meta SessionMetadataBlob,
	authority *repo.ReadAuthority,
	probe repo.GitProbe,
) (bool, error) {
	if sess.AccessDecision != nil && *sess.AccessDecision == AccessDecisionRevoked {
		return false, nil
	}
	if authority == nil {
		return false, nil
	}

	wsHint := derefStr(sess.WorkspaceHint)
	if wsHint != "" && !authority.AllowsWorkspacePath(wsHint) {
		return false, nil
	}

	// Collect all controlling repository IDs (resolved + monotonic read restrictions).
	repoIDSet := make(map[model.RepositoryID]struct{})
	if sess.ResolvedRepositoryID != nil && *sess.ResolvedRepositoryID != "" {
		if id, err := model.ParseRepositoryID(*sess.ResolvedRepositoryID); err == nil {
			repoIDSet[id] = struct{}{}
		}
	}
	for _, raw := range meta.RepositoryReadRestrictions {
		if id, err := model.ParseRepositoryID(raw); err == nil {
			repoIDSet[id] = struct{}{}
		}
	}

	var observedLoc *repo.WorkspaceGitLocation
	if wsHint != "" && probe != nil {
		if loc, err := probe.LocateWorkspace(ctx, wsHint); err == nil && loc.WorktreePath != "" {
			observedLoc = &loc
			// Retroactive `.git` check even before catalog refresh registers the repo:
			if authority.EvaluateTrust(ctx, loc.WorktreePath) != model.TrustTrusted {
				return false, nil
			}
		}
	}

	if len(repoIDSet) == 0 {
		// Pure NonRepository session with no restrictions: check workspace policy/trust.
		if wsHint != "" && authority.EvaluateTrust(ctx, wsHint) == model.TrustUntrusted {
			return false, nil
		}
		return true, nil
	}

	ids := make([]model.RepositoryID, 0, len(repoIDSet))
	for id := range repoIDSet {
		ids = append(ids, id)
	}
	gateStore := storeGateAdapter{store: st}
	blocked, toRevoke, err := repo.AssessRepositoryReads(ctx, gateStore, ids, authority, observedLoc)
	if err != nil {
		return false, err
	}
	if len(toRevoke) > 0 {
		_, _ = repo.RecordTrustRevocations(ctx, gateStore, toRevoke, 0)
	}
	return len(blocked) == 0, nil
}

// workspaceDiscoveryResult holds the resolved workspace classification and any
// newly discovered repository/worktree/snapshot IDs to bind to a session.
type workspaceDiscoveryResult struct {
	Kind           string
	RepositoryID   *string
	WorktreeID     *string
	SnapshotID     *string
	Untrusted      bool
	RevokeRepoID   *string
	GitLocation    *repo.WorkspaceGitLocation
	Resolution     *repo.RepositoryResolution
	RestrictedRepo []string
}

func discoverWorkspace(
	ctx context.Context,
	deps *Dependencies,
	view *repo.RepositoryCurrentView,
	workspaceHint string,
	sourceInstanceID string,
	cache *WorkspaceLocationCache,
	refreshGen uint64,
) (workspaceDiscoveryResult, error) {
	if workspaceHint == "" {
		return workspaceDiscoveryResult{Kind: WorkspaceResolutionUnavailable}, nil
	}
	probe := deps.gitProbe()

	var (
		loc *repo.WorkspaceGitLocation
		err error
	)
	if cache != nil {
		loc, err = cache.Lookup(ctx, workspaceHint, refreshGen, probe)
	} else {
		l, lerr := probe.LocateWorkspace(ctx, workspaceHint)
		var pErr *repo.ProbeUnavailableError
		if lerr != nil && errors.As(lerr, &pErr) && pErr.Reason == repo.ReasonNonGit {
			lerr = nil
		}
		err = lerr
		if err == nil && l.WorktreePath != "" {
			loc = &l
		}
	}
	if err != nil {
		return workspaceDiscoveryResult{Kind: WorkspaceResolutionUnavailable}, nil
	}

	// Non-Git directory -> NonRepository!
	if loc == nil {
		if deps.Authority != nil && deps.Authority.EvaluateTrust(ctx, workspaceHint) == model.TrustUntrusted {
			return workspaceDiscoveryResult{
				Kind:      WorkspaceResolutionNonRepository,
				Untrusted: true,
			}, nil
		}
		return workspaceDiscoveryResult{
			Kind: WorkspaceResolutionNonRepository,
		}, nil
	}

	// Git repository discovered: check 3-stage ReadAuthority trust FIRST!
	trust := model.TrustUnknown
	if deps.Authority != nil {
		trust = deps.Authority.EvaluateTrust(ctx, loc.WorktreePath)
	}
	// Check if an existing repository matches this common_dir filesystem identity.
	var existingRepo *repo.RepositoryInstance
	if view != nil {
		for _, r := range view.Repositories {
			if r.CommonDirFilesystem != nil && *r.CommonDirFilesystem == loc.CommonDirFilesystem {
				cp := r
				existingRepo = &cp
				break
			}
		}
	}

	if trust == model.TrustUntrusted {
		var revokeID *string
		if existingRepo != nil {
			s := existingRepo.RepositoryID.String()
			revokeID = &s
		}
		return workspaceDiscoveryResult{
			Kind:         WorkspaceResolutionRepository,
			RepositoryID: revokeID,
			Untrusted:    true,
			RevokeRepoID: revokeID,
			GitLocation:  loc,
		}, nil
	}
	if trust != model.TrustTrusted {
		return workspaceDiscoveryResult{
			Kind:        WorkspaceResolutionUnavailable,
			GitLocation: loc,
		}, nil
	}

	// Check sticky durable RepositoryReadGate if repository is already known.
	if existingRepo != nil {
		if !repo.RepositoryReadGate(*existingRepo, false) {
			s := existingRepo.RepositoryID.String()
			return workspaceDiscoveryResult{
				Kind:         WorkspaceResolutionRepository,
				RepositoryID: &s,
				Untrusted:    true,
				GitLocation:  loc,
			}, nil
		}
	}

	// Probe worktree and resolve physical repository/worktree identity.
	ev, err := repo.ProbeRepository(
		ctx,
		loc.WorktreePath,
		repo.HostTrustTrusted,
		[]string{sourceInstanceID},
		deps.nowUS(),
		repo.DefaultProbeLimits(),
		view.KnownAdminPaths(),
		view.KnownHeadOids(),
	)
	if err != nil {
		return workspaceDiscoveryResult{Kind: WorkspaceResolutionUnavailable, GitLocation: loc}, nil
	}
	if view == nil {
		view = repo.NewRepositoryCurrentView()
	}
	res, err := repo.ResolveRepository(repo.RepositoryResolveInput{
		View:     view,
		Evidence: &ev,
	})
	if err != nil || res.Kind == repo.ResolutionUnavailable || res.Kind == repo.ResolutionAmbiguous {
		return workspaceDiscoveryResult{Kind: WorkspaceResolutionAmbiguous, GitLocation: loc}, nil
	}

	// Locate resolved repository ID, worktree ID, and snapshot ID.
	var repoID, wtID, snapID string
	if len(res.Repositories) > 0 {
		repoID = res.Repositories[0].RepositoryID.String()
	} else if existingRepo != nil {
		repoID = existingRepo.RepositoryID.String()
	}
	for _, wt := range res.Worktrees {
		if wt.CurrentPath != nil && *wt.CurrentPath == loc.WorktreePath {
			wtID = wt.WorktreeInstanceID.String()
			if repoID == "" {
				repoID = wt.RepositoryInstanceID.String()
			}
			if wt.CurrentSnapshotID != nil {
				snapID = wt.CurrentSnapshotID.String()
			}
			break
		}
	}
	if wtID == "" {
		for _, wt := range view.Worktrees {
			if wt.RepositoryInstanceID.String() == repoID && wt.CurrentPath != nil && *wt.CurrentPath == loc.WorktreePath {
				wtID = wt.WorktreeInstanceID.String()
				if wt.CurrentSnapshotID != nil {
					snapID = wt.CurrentSnapshotID.String()
				}
				break
			}
		}
	}
	if snapID == "" && len(res.Snapshots) > 0 {
		snapID = res.Snapshots[0].WorktreeSnapshotID.String()
	}
	if repoID == "" {
		return workspaceDiscoveryResult{Kind: WorkspaceResolutionUnavailable, GitLocation: loc}, nil
	}

	return workspaceDiscoveryResult{
		Kind:         WorkspaceResolutionRepository,
		RepositoryID: strPtr(repoID),
		WorktreeID:   strPtr(wtID),
		SnapshotID:   strPtr(snapID),
		GitLocation:  loc,
		Resolution:   &res,
	}, nil
}

// safePendingSessionAncestor validates that an absent transcript's existing
// ancestor directory chain has no symlinks and resides beneath a private owner
// ancestor (matching catalog.rs safe_pending_session_ancestor).
func safePendingSessionAncestor(absPath string) bool {
	if _, err := security.ValidateLexicalAbsolutePath(absPath); err != nil {
		return false
	}
	dir := filepath.Dir(absPath)
	for {
		var st unix.Stat_t
		err := unix.Fstatat(unix.AT_FDCWD, dir, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return false
			}
			root, openErr := security.OpenExternalSource(dir)
			if openErr != nil {
				return false
			}
			_ = root.Close()
			return true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return false
		}
		dir = parent
	}
}
