//go:build linux

package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"evertrace/core/model"
	"evertrace/core/security"
	"evertrace/edge/ipc"
	"evertrace/edge/wire"
	hwagy "evertrace/edge/wire/agy"
	"evertrace/hosts/recovery"
	"evertrace/storage/store"
)

func (d *Daemon) handleRecoveryBarrier(
	ctx context.Context,
	cc *ipc.ConnContext,
	loc ipc.RecoveryBarrierLocator,
) (ipc.RecoveryTerminalResponse, error) {
	if cc == nil || cc.PeerCred == nil || cc.PeerCred.PID <= 0 || cc.PeerCred.UID != uint32(os.Geteuid()) {
		return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorUntrusted, "unauthorized recovery barrier peer")
	}
	if d.recoveryPaused.Load() {
		return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorMaintenanceMode, "recovery paused for maintenance")
	}
	d.recoveryGateMu.RLock()
	defer d.recoveryGateMu.RUnlock()
	if d.recoveryPaused.Load() {
		return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorMaintenanceMode, "recovery paused for maintenance")
	}

	existing, found, err := d.bundleStore.GetByRequestID(ctx, loc.RecoveryCaptureRequestID)
	if err != nil {
		return ipc.RecoveryTerminalResponse{}, mapSubsystemErr(err)
	}
	if found && existing.Status != recovery.StatusPending {
		return buildRecoveryTerminalResp(loc, existing.Status, &existing.BundleID), nil
	}

	snap := d.RuntimeSnapshot()
	if !found && (snap == nil || snap.RecoveryGate != wire.RecoveryGateActive) {
		return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorUntrusted, "recovery gate is disabled")
	}

	var (
		repoID       model.RepositoryID
		worktreeID   model.WorktreeID
		worktreeRoot string
		manifestID   string
		destrClass   = wire.ClassUnclassifiedToolMutation
		cmdDigest    = loc.SpoolRecordID
	)
	if snap != nil {
		manifestID = snap.RecoveryAdapterManifestID
	}

	if found {
		repoID = existing.RepositoryID
		worktreeID = existing.WorktreeID
		var meta recovery.BundleMetadata
		if json.Unmarshal([]byte(existing.MetadataJSON), &meta) == nil {
			if meta.AdapterManifestID != "" {
				manifestID = meta.AdapterManifestID
			}
			if meta.DestructiveClass != "" {
				destrClass = wire.DestructiveClass(meta.DestructiveClass)
			}
			if meta.CommandDigest != "" {
				cmdDigest = meta.CommandDigest
			}
		}
		wtPath, ok, err := d.loadActiveWorktreePath(ctx, worktreeID)
		if err != nil {
			return ipc.RecoveryTerminalResponse{}, err
		}
		if !ok {
			return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorUntrusted, "recovery target worktree unavailable")
		}
		worktreeRoot = filepath.Clean(wtPath)
		if resolved, err := filepath.EvalSymlinks(worktreeRoot); err == nil && resolved != "" {
			worktreeRoot = filepath.Clean(resolved)
		}
	} else {
		rID, wtID, wtPath, ok, err := d.resolveAdmittedWorktreeForPeer(ctx, cc, loc)
		if err != nil {
			return ipc.RecoveryTerminalResponse{}, err
		}
		if !ok {
			return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorUntrusted, "target path and peer cwd are not in an admitted worktree")
		}
		repoID = rID
		worktreeID = wtID
		worktreeRoot = wtPath
	}

	protectedTargets, allowAbsent, err := resolveProtectedBarrierTargets(loc, worktreeRoot)
	if err != nil {
		return ipc.RecoveryTerminalResponse{}, err
	}

	resp, err := d.recoverySvc.EvaluateAndCapture(ctx, recovery.RecoveryBarrierReq{
		RequestID:          loc.RecoveryCaptureRequestID,
		RepositoryID:       repoID,
		WorktreeID:         worktreeID,
		WorktreeRoot:       worktreeRoot,
		AdapterManifestID:  manifestID,
		DestructiveClass:   destrClass,
		CommandDigest:      cmdDigest,
		ProtectedTargets:   protectedTargets,
		AllowAbsentTargets: allowAbsent,
		NowUs:              d.nowUS(),
	})
	if err != nil {
		if errors.Is(err, recovery.ErrNotAdmitted) {
			return ipc.RecoveryTerminalResponse{}, model.NewError(model.ErrorInternal, err.Error())
		}
		return ipc.RecoveryTerminalResponse{}, mapRecoveryErr(err)
	}
	bid := resp.BundleID
	return buildRecoveryTerminalResp(loc, resp.Status, &bid), nil
}

func (d *Daemon) handleRequestRecovery(
	ctx context.Context,
	reqID model.RequestID,
	cmd ipc.RequestRecoveryCommand,
) (ipc.RecoveryActionResponse, error) {
	if err := reqID.Validate(); err != nil {
		return ipc.RecoveryActionResponse{}, model.NewError(model.ErrorInvalidInput, "invalid request_id")
	}
	if !cmd.Validate() {
		return ipc.RecoveryActionResponse{}, model.NewError(model.ErrorInvalidInput, "invalid request_recovery command")
	}

	targetKey := cmd.RecoveryBundleID.String() + "|" + cmd.TargetWorktreeInstanceID.String() + "|" + string(cmd.ApplicationKind)
	if replayed, found, err := lookupAuditReplay[ipc.RecoveryActionResponse](
		ctx, d, reqID.String(), "request_recovery", "recovery_bundle", targetKey,
	); err != nil {
		return ipc.RecoveryActionResponse{}, err
	} else if found {
		replayed.Replayed = true
		return *replayed, nil
	}

	if cmd.ApplicationKind != ipc.RecoveryApplicationPatch {
		reason := ipc.RecoveryUnsupportedApplicationKind
		return ipc.RecoveryActionResponse{UnsupportedReason: &reason}, nil
	}

	wtRoot, ok, err := d.loadActiveWorktreePath(ctx, cmd.TargetWorktreeInstanceID)
	if err != nil {
		return ipc.RecoveryActionResponse{}, err
	}
	if !ok {
		reason := ipc.RecoveryUnsupportedTargetUnavailable
		return ipc.RecoveryActionResponse{UnsupportedReason: &reason}, nil
	}

	res, err := d.recoverySvc.ApplySupervisedPatch(ctx, recovery.ApplyPatchReq{
		BundleID:     cmd.RecoveryBundleID,
		WorktreeID:   cmd.TargetWorktreeInstanceID,
		WorktreeRoot: wtRoot,
	})
	if errors.Is(err, recovery.ErrBundleNotFound) {
		return ipc.RecoveryActionResponse{}, model.NewError(model.ErrorNotFound, "recovery bundle not found")
	}
	if errors.Is(err, recovery.ErrFenceBusy) {
		return ipc.RecoveryActionResponse{}, model.NewError(model.ErrorConflict, "worktree recovery fence is busy")
	}
	if res.Status == recovery.PatchRejected {
		reason := mapPatchRejectReason(res.Reason)
		return ipc.RecoveryActionResponse{UnsupportedReason: &reason}, nil
	}

	appID := model.NewRecoveryApplicationID()
	var appStatus ipc.RecoveryApplicationStatus
	switch res.Status {
	case recovery.PatchApplied:
		appStatus = ipc.RecoveryApplicationApplied
	case recovery.PatchFailed:
		appStatus = ipc.RecoveryApplicationFailed
	default:
		appStatus = ipc.RecoveryApplicationUnknown
	}
	out := ipc.RecoveryActionResponse{
		RecoveryApplicationID: &appID,
		ApplicationStatus:     &appStatus,
		Replayed:              false,
	}
	if err := d.persistAuditReplay(ctx, reqID.String(), "cli_admin", "request_recovery", "recovery_bundle", targetKey, out); err != nil {
		return ipc.RecoveryActionResponse{}, err
	}
	return out, nil
}

func (d *Daemon) loadActiveWorktreePath(ctx context.Context, wtID model.WorktreeID) (string, bool, error) {
	var (
		path  string
		found bool
	)
	err := d.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		wts, rErr := rx.ListActiveAdmittedWorktrees(wtID.String())
		if rErr != nil {
			return rErr
		}
		if len(wts) > 0 && wts[0].CurrentPath != "" {
			path = wts[0].CurrentPath
			found = true
		}
		return nil
	})
	if err != nil {
		return "", false, mapSubsystemErr(err)
	}
	return path, found, nil
}

type admittedWorktreeEntry struct {
	repoID model.RepositoryID
	wtID   model.WorktreeID
	root   string
}

func (d *Daemon) resolveAdmittedWorktreeForPeer(
	ctx context.Context,
	cc *ipc.ConnContext,
	loc ipc.RecoveryBarrierLocator,
) (model.RepositoryID, model.WorktreeID, string, bool, error) {
	if cc == nil || cc.PeerCred == nil || cc.PeerCred.PID <= 0 || cc.PeerCred.UID != uint32(os.Geteuid()) {
		return "", "", "", false, nil
	}

	worktrees, err := d.loadActiveAdmittedWorktrees(ctx)
	if err != nil {
		return "", "", "", false, err
	}
	if len(worktrees) == 0 {
		return "", "", "", false, nil
	}

	candidates := collectBarrierTargetCandidates(loc)
	if len(candidates) > 0 {
		var matched *admittedWorktreeEntry
		for _, rawTarget := range candidates {
			canon, err := canonicalizeExistingBarrierPath(rawTarget)
			if err != nil {
				return "", "", "", false, model.NewError(
					model.ErrorScopeUnresolved,
					"recovery target path could not be safely canonicalized",
				)
			}
			wt, found, ambiguous := matchDeepestAdmittedWorktree(canon, worktrees)
			if ambiguous {
				return "", "", "", false, model.NewError(model.ErrorScopeUnresolved, "ambiguous admitted worktree match for recovery target")
			}
			if !found {
				if isStrictAncestorOfAdmittedWorktree(canon, worktrees) {
					return "", "", "", false, model.NewError(
						model.ErrorScopeUnresolved,
						"recovery target is a strict ancestor of an admitted worktree",
					)
				}
				continue
			}
			if matched == nil {
				cp := wt
				matched = &cp
			} else if matched.wtID != wt.wtID {
				return "", "", "", false, model.NewError(model.ErrorScopeUnresolved, "recovery barrier targets span multiple admitted worktrees")
			}
		}
		if matched != nil {
			return matched.repoID, matched.wtID, matched.root, true, nil
		}
	}

	peerCwd, err := readVerifiedPeerCwd(cc.PeerCred)
	if err != nil {
		return "", "", "", false, model.NewError(
			model.ErrorScopeUnresolved,
			"recovery peer cwd could not be verified",
		)
	}
	resolvedPeerCwd, err := filepath.EvalSymlinks(filepath.Clean(peerCwd))
	if err != nil || resolvedPeerCwd == "" {
		return "", "", "", false, model.NewError(
			model.ErrorScopeUnresolved,
			"recovery peer cwd could not be canonicalized",
		)
	}
	wt, found, ambiguous := matchDeepestAdmittedWorktree(filepath.Clean(resolvedPeerCwd), worktrees)
	if ambiguous {
		return "", "", "", false, model.NewError(model.ErrorScopeUnresolved, "ambiguous admitted worktree match for peer cwd")
	}
	if !found {
		return "", "", "", false, nil
	}
	return wt.repoID, wt.wtID, wt.root, true, nil
}

func readVerifiedPeerCwd(cred *ipc.PeerCredentials) (string, error) {
	euid := uint32(os.Geteuid())
	if cred == nil || cred.PID <= 0 || cred.UID != euid {
		return "", security.ErrPeerUnauthorized
	}
	selfProc, err := security.InspectProcess(int32(os.Getpid()))
	if err != nil {
		return "", err
	}
	defer selfProc.Close()

	peerProc, err := security.InspectProcess(cred.PID)
	if err != nil {
		return "", err
	}
	defer peerProc.Close()

	if peerProc.UID() != cred.UID || peerProc.UID() != euid ||
		peerProc.Namespaces() != selfProc.Namespaces() {
		return "", security.ErrPeerUnauthorized
	}
	cwd, err := peerProc.ReadCwd()
	if err != nil {
		return "", err
	}
	if err := peerProc.Revalidate(); err != nil {
		return "", err
	}
	return cwd, nil
}

func (d *Daemon) loadActiveAdmittedWorktrees(ctx context.Context) ([]admittedWorktreeEntry, error) {
	var out []admittedWorktreeEntry
	err := d.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		wts, rErr := rx.ListActiveAdmittedWorktrees("")
		if rErr != nil {
			return rErr
		}
		for _, wt := range wts {
			rID, rErr := model.ParseRepositoryID(wt.RepositoryID)
			wID, wErr := model.ParseWorktreeID(wt.WorktreeID)
			if rErr != nil || wErr != nil || wt.CurrentPath == "" {
				continue
			}
			root := filepath.Clean(wt.CurrentPath)
			if resolved, err := filepath.EvalSymlinks(root); err == nil && resolved != "" {
				root = filepath.Clean(resolved)
			}
			out = append(out, admittedWorktreeEntry{
				repoID: rID,
				wtID:   wID,
				root:   root,
			})
		}
		return nil
	})
	if err != nil {
		return nil, mapSubsystemErr(err)
	}
	return out, nil
}

const (
	maxBarrierSymlinkHops    = 40
	maxBarrierPathComponents = 4096
)

var errBarrierSymlinkLoop = errors.New("recovery barrier symlink hop limit exceeded")

func canonicalizeExistingBarrierPath(rawPath string) (string, error) {
	if !wire.ValidLexicalAbsolutePath(rawPath) {
		return "", errors.New("invalid barrier target path")
	}
	parts := splitBarrierPathParts(rawPath)
	resolved := "/"
	hops := 0

	for len(parts) > 0 {
		comp := parts[0]
		parts = parts[1:]
		if comp == "" || comp == "." {
			continue
		}
		if comp == ".." {
			resolved = filepath.Dir(resolved)
			continue
		}
		next := filepath.Join(resolved, comp)
		info, err := os.Lstat(next)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				resolved = next
				continue
			}
			return "", err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			hops++
			if hops > maxBarrierSymlinkHops {
				return "", errBarrierSymlinkLoop
			}
			linkTarget, err := os.Readlink(next)
			if err != nil {
				return "", err
			}
			if linkTarget == "" || strings.IndexByte(linkTarget, 0) >= 0 {
				return "", errors.New("invalid symlink target in barrier path")
			}
			targetParts := splitBarrierPathParts(linkTarget)
			if len(targetParts)+len(parts) > maxBarrierPathComponents {
				return "", errBarrierSymlinkLoop
			}
			if filepath.IsAbs(linkTarget) {
				resolved = "/"
			}
			parts = append(targetParts, parts...)
			continue
		}
		resolved = next
	}
	return filepath.Clean(resolved), nil
}

func splitBarrierPathParts(p string) []string {
	raw := strings.Split(p, "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg != "" && seg != "." {
			out = append(out, seg)
		}
	}
	return out
}

func matchDeepestAdmittedWorktree(
	canonPath string,
	worktrees []admittedWorktreeEntry,
) (admittedWorktreeEntry, bool, bool) {
	var (
		best  admittedWorktreeEntry
		found bool
		tied  bool
	)
	for _, wt := range worktrees {
		if !wire.PathHasPrefix(canonPath, wt.root) {
			continue
		}
		switch {
		case !found || len(wt.root) > len(best.root):
			best = wt
			found = true
			tied = false
		case len(wt.root) == len(best.root) && wt.wtID != best.wtID:
			tied = true
		}
	}
	if !found || tied {
		return admittedWorktreeEntry{}, false, tied
	}
	return best, true, false
}

func isStrictAncestorOfAdmittedWorktree(
	canonPath string,
	worktrees []admittedWorktreeEntry,
) bool {
	for _, wt := range worktrees {
		if wt.root != canonPath && wire.PathHasPrefix(wt.root, canonPath) {
			return true
		}
	}
	return false
}

func collectBarrierTargetCandidates(loc ipc.RecoveryBarrierLocator) []string {
	total := len(loc.ProtectedTargets) + len(loc.TargetPaths) + 1
	candidates := make([]string, 0, total)
	seen := make(map[string]struct{}, total)
	add := func(p string) {
		if p == "" {
			return
		}
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		candidates = append(candidates, p)
	}
	for _, p := range loc.ProtectedTargets {
		add(p)
	}
	for _, p := range loc.TargetPaths {
		add(p)
	}
	add(loc.TargetPath)
	return candidates
}

func allowAbsentRecoveryTargets(toolName string) bool {
	return hwagy.AllowAbsentTargets(toolName) || toolName == "write"
}

func isStrictFileTargetTool(toolName string) bool {
	switch toolName {
	case "edit_file", "write_file", "edit", "write":
		return true
	default:
		return false
	}
}

func resolveProtectedBarrierTargets(
	loc ipc.RecoveryBarrierLocator,
	worktreeRoot string,
) ([]string, bool, error) {
	allowAbsent := allowAbsentRecoveryTargets(loc.ToolName)
	canonRoot := filepath.Clean(worktreeRoot)
	if resolved, err := filepath.EvalSymlinks(canonRoot); err == nil && resolved != "" {
		canonRoot = filepath.Clean(resolved)
	}

	var strictRaw []string
	if len(loc.ProtectedTargets) > 0 {
		strictRaw = loc.ProtectedTargets
	} else if isStrictFileTargetTool(loc.ToolName) {
		strictRaw = collectBarrierTargetCandidates(loc)
	}
	if len(strictRaw) > 0 {
		out := make([]string, 0, len(strictRaw))
		seen := make(map[string]struct{}, len(strictRaw))
		for _, raw := range strictRaw {
			canon, err := canonicalizeExistingBarrierPath(raw)
			if err != nil {
				return nil, false, model.NewError(
					model.ErrorScopeUnresolved,
					"recovery protected target could not be safely canonicalized",
				)
			}
			if _, dup := seen[canon]; dup {
				continue
			}
			seen[canon] = struct{}{}
			out = append(out, canon)
		}
		return out, allowAbsent, nil
	}

	candidates := collectBarrierTargetCandidates(loc)
	if len(candidates) == 0 {
		return nil, false, nil
	}
	var (
		out  []string
		seen = make(map[string]struct{}, len(candidates))
	)
	for _, raw := range candidates {
		canon, err := canonicalizeExistingBarrierPath(raw)
		if err != nil {
			return nil, false, model.NewError(
				model.ErrorScopeUnresolved,
				"recovery target path could not be safely canonicalized",
			)
		}
		if canon == canonRoot || !wire.PathHasPrefix(canon, canonRoot) {
			continue
		}
		if _, dup := seen[canon]; dup {
			continue
		}
		info, err := os.Lstat(canon)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		seen[canon] = struct{}{}
		out = append(out, canon)
	}
	return out, false, nil
}
