package importer

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/hosts/adapter"
	"evertrace/hosts/repo"
	"evertrace/storage/store"

	"golang.org/x/sys/unix"
)

type WorkspaceLocationCache struct {
	maxEntries int
	gen        uint64
	entries    map[string]*repo.WorkspaceGitLocation
}

func NewWorkspaceLocationCache(maxEntries int) *WorkspaceLocationCache {
	if maxEntries <= 0 {
		maxEntries = MaxWorkspaceLocationCache
	}
	return &WorkspaceLocationCache{maxEntries: maxEntries, entries: make(map[string]*repo.WorkspaceGitLocation, maxEntries)}
}

func (c *WorkspaceLocationCache) Lookup(
	ctx context.Context, workspace string, refreshGen uint64, probe repo.GitProbe,
) (*repo.WorkspaceGitLocation, error) {
	if workspace == "" {
		return nil, nil
	}
	if refreshGen != c.gen {
		clear(c.entries)
		c.gen = refreshGen
	}
	if loc, ok := c.entries[workspace]; ok {
		return loc, nil
	}
	loc, err := probe.LocateWorkspace(ctx, workspace)
	if err != nil {
		var pErr *repo.ProbeUnavailableError
		if errors.As(err, &pErr) && pErr.Reason == repo.ReasonNonGit {
			loc, err = repo.WorkspaceGitLocation{}, nil
		} else {
			return nil, err
		}
	}
	var locPtr *repo.WorkspaceGitLocation
	if loc.WorktreePath != "" {
		cp := loc
		locPtr = &cp
	}
	if len(c.entries) >= c.maxEntries {
		clear(c.entries)
	}
	c.entries[workspace] = locPtr
	return locPtr, nil
}

func RetainReadRestrictions(
	meta, old *SessionMetadataBlob, workspaceHint string, resolvedRepoID *string,
	view *repo.RepositoryCurrentView, loc *repo.WorkspaceGitLocation,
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
	if resolvedRepoID != nil {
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
			if worktreeMatchesWorkspace(workspaceHint, wt, loc) {
				if err := add(wt.RepositoryInstanceID.String()); err != nil {
					return err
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

func pathMatches(workspaceHint, p string, loc *repo.WorkspaceGitLocation) bool {
	if loc != nil {
		return p == loc.WorktreePath
	}
	return workspaceMatchesPath(workspaceHint, p)
}

func repoMatchesWorkspace(workspaceHint string, r repo.RepositoryInstance, loc *repo.WorkspaceGitLocation) bool {
	if loc != nil && r.CommonDirFilesystem != nil && *r.CommonDirFilesystem == loc.CommonDirFilesystem {
		return true
	}
	if pathMatches(workspaceHint, r.CurrentPath, loc) {
		return true
	}
	for _, p := range r.PathHistory {
		if pathMatches(workspaceHint, p.Path, loc) {
			return true
		}
	}
	return false
}

func worktreeMatchesWorkspace(workspaceHint string, wt repo.WorktreeInstance, loc *repo.WorkspaceGitLocation) bool {
	if wt.CurrentPath != nil && pathMatches(workspaceHint, *wt.CurrentPath, loc) {
		return true
	}
	for _, obs := range wt.PathHistory {
		if pathMatches(workspaceHint, obs.Path, loc) {
			return true
		}
	}
	return false
}

func workspaceMatchesPath(workspace, repoPath string) bool {
	if workspace == "" || repoPath == "" {
		return false
	}
	ws, rp := filepath.Clean(workspace), filepath.Clean(repoPath)
	if ws == rp {
		return true
	}
	if rp == "/" {
		return strings.HasPrefix(ws, "/")
	}
	return strings.HasPrefix(ws, rp+"/") || strings.HasPrefix(rp, ws+"/")
}

func ReconcileSourceRevision(old store.Session, cand *adapter.SessionCandidate) {
	if cand.Fingerprint == old.SourceFingerprint ||
		cand.FileID.Size > old.FileSize ||
		(cand.RelPath != old.SourcePath && cand.FileID.Size == old.FileSize) {
		cand.SourceRevision = old.SourceRevision
		return
	}
	cand.SourceRevision = cand.Fingerprint
}

func CheckSessionReadAllowed(
	ctx context.Context, st *store.Store, sess store.Session, meta SessionMetadataBlob,
	authority *repo.ReadAuthority, probe repo.GitProbe,
) (bool, error) {
	if (sess.AccessDecision != nil && *sess.AccessDecision == AccessDecisionRevoked) || authority == nil {
		return false, nil
	}
	wsHint := derefStr(sess.WorkspaceHint)
	if wsHint != "" && !authority.AllowsWorkspacePath(wsHint) {
		return false, nil
	}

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
			if authority.EvaluateTrust(ctx, loc.WorktreePath) != model.TrustTrusted {
				return false, nil
			}
		}
	}
	if len(repoIDSet) == 0 {
		return wsHint == "" || authority.EvaluateTrust(ctx, wsHint) != model.TrustUntrusted, nil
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

func retryOnStaleRepoView(ctx context.Context, fn func(attempt int) error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fn(0)
}

type workspaceDiscoveryResult struct {
	Kind           string
	RepositoryID   *string
	WorktreeID     *string
	SnapshotID     *string
	Untrusted      bool
	RevokeRepoID   *string
	GitLocation    *repo.WorkspaceGitLocation
	ProbeEvidence  *repo.GitProbeEvidence
	Resolution     *repo.RepositoryResolution
	RestrictedRepo []string
}

func discoverWorkspace(
	ctx context.Context, deps *Dependencies, view *repo.RepositoryCurrentView,
	workspaceHint, sourceInstanceID string, cache *WorkspaceLocationCache, refreshGen uint64,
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
	if loc == nil {
		untrusted := deps.Authority != nil && deps.Authority.EvaluateTrust(ctx, workspaceHint) == model.TrustUntrusted
		return workspaceDiscoveryResult{Kind: WorkspaceResolutionNonRepository, Untrusted: untrusted}, nil
	}

	trust := model.TrustUnknown
	if deps.Authority != nil {
		trust = deps.Authority.EvaluateTrust(ctx, loc.WorktreePath)
	}
	existing := findViewRepoByFS(view, loc.CommonDirFilesystem)
	if trust == model.TrustUntrusted {
		var revokeID *string
		if existing != nil {
			s := existing.RepositoryID.String()
			revokeID = &s
		}
		return workspaceDiscoveryResult{
			Kind: WorkspaceResolutionRepository, RepositoryID: revokeID, Untrusted: true, RevokeRepoID: revokeID, GitLocation: loc,
		}, nil
	}
	if trust != model.TrustTrusted {
		return workspaceDiscoveryResult{Kind: WorkspaceResolutionUnavailable, GitLocation: loc}, nil
	}
	if existing != nil && !repo.RepositoryReadGate(*existing, false) {
		s := existing.RepositoryID.String()
		return workspaceDiscoveryResult{Kind: WorkspaceResolutionRepository, RepositoryID: &s, Untrusted: true, GitLocation: loc}, nil
	}

	ev, err := repo.ProbeRepository(ctx, loc.WorktreePath, repo.HostTrustTrusted, []string{sourceInstanceID}, deps.nowUS(), repo.DefaultProbeLimits())
	if err != nil || ev.UnavailableReason != nil || ev.WorktreeRoot == nil || ev.CommonDirFilesystem == nil {
		return workspaceDiscoveryResult{Kind: WorkspaceResolutionAmbiguous, GitLocation: loc}, nil
	}

	evCopy := ev
	res := workspaceDiscoveryResult{Kind: WorkspaceResolutionRepository, GitLocation: loc, ProbeEvidence: &evCopy}
	if existing != nil {
		s := existing.RepositoryID.String()
		res.RepositoryID = &s
		for _, wt := range view.Worktrees {
			if wt.RepositoryInstanceID == existing.RepositoryID && !wt.Lifecycle.IsTerminal() &&
				(wt.ActiveGitDir() == loc.GitDir || (wt.CurrentPath != nil && *wt.CurrentPath == loc.WorktreePath)) {
				w := wt.WorktreeInstanceID.String()
				res.WorktreeID = &w
				break
			}
		}
	}
	return res, nil
}

func findViewRepoByFS(view *repo.RepositoryCurrentView, fs repo.FilesystemIdentity) *repo.RepositoryInstance {
	if view == nil {
		return nil
	}
	var best *repo.RepositoryInstance
	for _, r := range view.Repositories {
		if r.CommonDirFilesystem != nil && *r.CommonDirFilesystem == fs &&
			(best == nil || r.RepositoryID.String() < best.RepositoryID.String()) {
			cp := r
			best = &cp
		}
	}
	return best
}

func extractDiscoveryIDs(
	res repo.RepositoryResolution, view *repo.RepositoryCurrentView, loc *repo.WorkspaceGitLocation, ev *repo.GitProbeEvidence,
) (repoID, wtID, snapID string) {
	if len(res.Repositories) > 0 {
		repoID = res.Repositories[0].RepositoryID.String()
	}
	if repoID == "" && view != nil && loc != nil {
		var matches []repo.RepositoryInstance
		for _, r := range view.Repositories {
			if r.CommonDirFilesystem != nil && *r.CommonDirFilesystem == loc.CommonDirFilesystem {
				matches = append(matches, r)
			}
		}
		if len(matches) == 1 {
			repoID = matches[0].RepositoryID.String()
		} else if len(matches) > 1 {
			for _, r := range matches {
				if viewRepoMatchesHead(view, r.RepositoryID, ev) {
					repoID = r.RepositoryID.String()
					break
				}
			}
		}
	}
	for _, wt := range res.Worktrees {
		if !wt.Lifecycle.IsTerminal() && (repoID == "" || wt.RepositoryInstanceID.String() == repoID) {
			wtID = wt.WorktreeInstanceID.String()
			break
		}
	}
	return repoID, wtID, snapID
}

func viewRepoMatchesHead(view *repo.RepositoryCurrentView, repoID model.RepositoryID, ev *repo.GitProbeEvidence) bool {
	if view == nil || ev == nil {
		return false
	}
	hasKnownHead, hasUnborn := false, false
	for _, wt := range view.Worktrees {
		if wt.RepositoryInstanceID != repoID || wt.CurrentSnapshotID == nil {
			continue
		}
		if snap, ok := view.Snapshots[*wt.CurrentSnapshotID]; ok {
			if snap.HeadOid == nil {
				hasUnborn = true
			} else {
				hasKnownHead = true
				if ev.HeadOid != nil && *snap.HeadOid == ev.HeadOid.String() {
					return true
				}
			}
		}
	}
	return !hasKnownHead && hasUnborn
}

func safePendingSessionAncestor(absPath string) bool {
	if _, err := security.ValidateLexicalAbsolutePath(absPath); err != nil {
		return false
	}
	for dir := filepath.Dir(absPath); ; {
		var st unix.Stat_t
		if err := unix.Fstatat(unix.AT_FDCWD, dir, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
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
