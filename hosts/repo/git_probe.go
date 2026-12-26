package repo

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

type ProbeLimits struct {
	MaxStdoutBytes    int
	MaxStderrBytes    int
	MaxRecords        int
	MaxUntrackedPaths int
	MaxDiffBytes      int
	MaxDuration       time.Duration
}

func DefaultProbeLimits() ProbeLimits {
	return ProbeLimits{
		MaxStdoutBytes:    1 << 20,
		MaxStderrBytes:    16 << 10,
		MaxRecords:        4096,
		MaxUntrackedPaths: 1024,
		MaxDiffBytes:      1 << 20,
		MaxDuration:       10 * time.Second,
	}
}

func (l ProbeLimits) Validate() error {
	if l.MaxStdoutBytes <= 0 || l.MaxStderrBytes <= 0 || l.MaxRecords <= 0 ||
		l.MaxUntrackedPaths <= 0 || l.MaxDiffBytes <= 0 || l.MaxDuration <= 0 {
		return ErrInvalidInput
	}
	return nil
}

type GitOid struct{ value string }

func ParseGitOid(value string) (GitOid, error) {
	if len(value) != 40 && len(value) != 64 {
		return GitOid{}, ErrInvalidInput
	}
	for i := 0; i < len(value); i++ {
		if c := value[i]; !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return GitOid{}, ErrInvalidInput
		}
	}
	return GitOid{value: value}, nil
}

func (o GitOid) String() string { return o.value }
func (o GitOid) IsZero() bool   { return o.value == "" }

func isAllZeroOid(value string) bool {
	return (len(value) == 40 || len(value) == 64) && strings.Trim(value, "0") == ""
}

type GitProbeOpKind uint8

const (
	OpRevParseIdentity GitProbeOpKind = iota + 1
	OpWorktreeListPorcelain
	OpConfigCoreWorktree
)

type GitProbeOp struct{ Kind GitProbeOpKind }

func (op GitProbeOp) Argv() ([]string, error) {
	switch op.Kind {
	case OpRevParseIdentity:
		return []string{
			"--no-pager", "rev-parse",
			"--is-inside-work-tree", "--show-toplevel", "--git-dir", "--git-common-dir", "--show-object-format",
		}, nil
	case OpWorktreeListPorcelain:
		return []string{"--no-pager", "worktree", "list", "--porcelain", "-z"}, nil
	case OpConfigCoreWorktree:
		return []string{"--no-pager", "config", "--local", "--get", "core.worktree"}, nil
	default:
		return nil, ErrInvalidInput
	}
}

func HermeticGitEnv() []string {
	return []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_PAGER=cat",
		"HOME=/nonexistent",
		"PAGER=cat",
		"LC_ALL=C",
		"PATH=/usr/bin:/bin",
		"XDG_CONFIG_HOME=/nonexistent",
	}
}

func resolveHermeticGitBinary() (string, error) {
	for _, candidate := range []string{"/usr/bin/git", "/bin/git"} {
		if st, err := os.Stat(candidate); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", &ProbeUnavailableError{Reason: ReasonSpawnFailed}
}

type WorktreeAdminEntry struct {
	Path     string
	GitDir   *string
	Head     *GitOid
	Branch   *string
	Detached bool
	Locked   bool
	Prunable bool
}

type GitProbeEvidence struct {
	ProbeSchemaVersion   uint32
	CandidatePath        string
	OccurredAtUs         int64
	EvidenceRefs         []string
	UnavailableReason    *ProbeUnavailableReason
	WorktreeRoot         *string
	GitDir               *string
	CommonDir            *string
	CommonDirFilesystem  *FilesystemIdentity
	ObjectFormat         GitObjectFormat
	HeadOid              *GitOid
	BranchRef            *string
	DetachedHead         *bool
	WorktreeEntries      []WorktreeAdminEntry
	WorktreeListComplete bool
}

func unavailableEvidence(candidatePath string, occurredAtUs int64, refs []string, reason ProbeUnavailableReason) GitProbeEvidence {
	r := reason
	return GitProbeEvidence{
		ProbeSchemaVersion: GitProbeSchemaVersion,
		CandidatePath:      candidatePath,
		OccurredAtUs:       occurredAtUs,
		EvidenceRefs:       slices.Clone(refs),
		UnavailableReason:  &r,
	}
}

type commandOutput struct {
	code      int
	hasCode   bool
	stdout    []byte
	truncated bool
	timedOut  bool
}

type limitWriter struct {
	buf       bytes.Buffer
	limit     int
	keep      bool
	truncated *atomic.Bool
	onExceed  func()
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.limit {
		if w.keep {
			if rem := w.limit - w.buf.Len(); rem > 0 {
				w.buf.Write(p[:rem])
			}
		}
		if w.truncated.CompareAndSwap(false, true) && w.onExceed != nil {
			w.onExceed()
		}
		return len(p), nil
	}
	if w.keep {
		w.buf.Write(p)
	}
	return len(p), nil
}

func runOp(ctx context.Context, cwd string, op GitProbeOp, limits ProbeLimits) (commandOutput, *ProbeUnavailableError) {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return commandOutput{}, &ProbeUnavailableError{Reason: ReasonTimeout}
	}
	argv, err := op.Argv()
	if err != nil {
		return commandOutput{}, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	gitBin, err := resolveHermeticGitBinary()
	if err != nil {
		return commandOutput{}, &ProbeUnavailableError{Reason: ReasonSpawnFailed}
	}

	runCtx, cancel := context.WithTimeout(ctx, limits.MaxDuration)
	defer cancel()

	cmd := exec.CommandContext(runCtx, gitBin, argv...)
	cmd.Dir = cwd
	cmd.Env = HermeticGitEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	killGroup := func() {
		if cmd.Process != nil && cmd.Process.Pid > 0 {
			_ = unix.Kill(-cmd.Process.Pid, unix.SIGKILL)
			_ = cmd.Process.Kill()
		}
	}
	cmd.Cancel = func() error {
		killGroup()
		return nil
	}

	var truncated atomic.Bool
	stdoutW := &limitWriter{limit: limits.MaxStdoutBytes, keep: true, truncated: &truncated, onExceed: killGroup}
	stderrW := &limitWriter{limit: limits.MaxStderrBytes, keep: false, truncated: &truncated, onExceed: killGroup}
	cmd.Stdout = stdoutW
	cmd.Stderr = stderrW

	runErr := cmd.Run()
	out := commandOutput{
		stdout:    stdoutW.buf.Bytes(),
		truncated: truncated.Load(),
		timedOut:  runCtx.Err() != nil,
	}
	if runErr == nil {
		out.code = 0
		out.hasCode = true
		return out, nil
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Exited() {
			out.code = ws.ExitStatus()
			out.hasCode = true
		}
		return out, nil
	}
	if out.truncated || out.timedOut {
		return out, nil
	}
	if errors.Is(runErr, os.ErrPermission) || errors.Is(runErr, syscall.EACCES) || errors.Is(runErr, syscall.EPERM) {
		return commandOutput{}, &ProbeUnavailableError{Reason: ReasonPermissionDenied}
	}
	return commandOutput{}, &ProbeUnavailableError{Reason: ReasonSpawnFailed}
}

func ProbeRepository(
	ctx context.Context, candidatePath string, trust HostTrustDecision, evidenceRefs []string, occurredAtUs int64, limits ProbeLimits,
) (GitProbeEvidence, error) {
	if err := limits.Validate(); err != nil {
		return GitProbeEvidence{}, err
	}
	if occurredAtUs < 0 || len(evidenceRefs) == 0 || !filepath.IsAbs(candidatePath) {
		return GitProbeEvidence{}, ErrInvalidInput
	}
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithTimeout(ctx, limits.MaxDuration)
	defer cancel()

	unavail := func(r ProbeUnavailableReason) (GitProbeEvidence, error) {
		return unavailableEvidence(candidatePath, occurredAtUs, evidenceRefs, r), nil
	}
	if !trust.PermitsContentProbe() {
		return unavail(ReasonTrustDenied)
	}
	fi, err := os.Lstat(candidatePath)
	if err != nil {
		return unavail(mapFSError(err))
	}
	if !fi.IsDir() {
		return unavail(ReasonNonGit)
	}
	commandCwd, err := filepath.EvalSymlinks(candidatePath)
	if err != nil {
		return unavail(mapFSError(err))
	}

	idOut, idErr := runOp(runCtx, commandCwd, GitProbeOp{Kind: OpRevParseIdentity}, limits)
	if idErr != nil {
		return unavail(idErr.Reason)
	}
	if idOut.timedOut {
		return unavail(ReasonTimeout)
	}
	if idOut.truncated {
		return unavail(ReasonCorruptAdminMetadata)
	}
	if !idOut.hasCode || idOut.code != 0 {
		hasSigns, signErr := WorkspaceHasGitSigns(runCtx, commandCwd)
		if signErr != nil {
			var pue *ProbeUnavailableError
			if errors.As(signErr, &pue) {
				return unavail(pue.Reason)
			}
			return unavail(ReasonCorruptAdminMetadata)
		}
		if !hasSigns && idOut.hasCode && idOut.code == 128 {
			return unavail(ReasonNonGit)
		}
		return unavail(ReasonCorruptAdminMetadata)
	}
	if !utf8.Valid(idOut.stdout) {
		return unavail(ReasonCorruptAdminMetadata)
	}
	lines := strings.Split(strings.TrimSuffix(string(idOut.stdout), "\n"), "\n")
	if len(lines) != 5 || lines[0] != "true" {
		return unavail(ReasonCorruptAdminMetadata)
	}

	canon := func(p string) string {
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			return resolved
		}
		return p
	}
	wtRoot := canon(lines[1])
	gitDirPath := canon(absolutizePath(commandCwd, lines[2]))
	commonDirPath := canon(absolutizePath(commandCwd, lines[3]))
	objFmt, err := ParseGitObjectFormat(lines[4])
	if err != nil {
		return unavail(ReasonCorruptAdminMetadata)
	}
	commonFS, fsErr := filesystemIdentity(commonDirPath)
	if fsErr != nil {
		return unavail(fsErr.Reason)
	}

	evidence := GitProbeEvidence{
		ProbeSchemaVersion:   GitProbeSchemaVersion,
		CandidatePath:        candidatePath,
		OccurredAtUs:         occurredAtUs,
		EvidenceRefs:         slices.Clone(evidenceRefs),
		WorktreeRoot:         &wtRoot,
		GitDir:               &gitDirPath,
		CommonDir:            &commonDirPath,
		CommonDirFilesystem:  &commonFS,
		ObjectFormat:         objFmt,
		WorktreeListComplete: true,
	}

	wtOut, wtErr := runOp(runCtx, commandCwd, GitProbeOp{Kind: OpWorktreeListPorcelain}, limits)
	if wtErr == nil && !wtOut.timedOut && !wtOut.truncated && wtOut.hasCode && wtOut.code == 0 {
		entries := parseWorktreeListPorcelain(runCtx, wtOut.stdout, commonDirPath, wtRoot, gitDirPath, limits)
		if len(entries) > limits.MaxRecords {
			evidence.WorktreeListComplete = false
			entries = entries[:limits.MaxRecords]
		}
		evidence.WorktreeEntries = entries
	} else {
		evidence.WorktreeListComplete = false
	}

	hasCandidate := false
	for i := range evidence.WorktreeEntries {
		e := &evidence.WorktreeEntries[i]
		if e.Path == wtRoot {
			hasCandidate = true
			if e.GitDir == nil {
				g := gitDirPath
				e.GitDir = &g
			}
			evidence.HeadOid, evidence.BranchRef = e.Head, e.Branch
			d := e.Detached
			evidence.DetachedHead = &d
			break
		}
	}
	if !hasCandidate {
		g := gitDirPath
		evidence.WorktreeEntries = append(evidence.WorktreeEntries, WorktreeAdminEntry{Path: wtRoot, GitDir: &g})
	}
	return evidence, nil
}

func parseWorktreeListPorcelain(
	ctx context.Context, raw []byte, commonDir, candRoot, candGitDir string, limits ProbeLimits,
) []WorktreeAdminEntry {
	linkedGitDirs := loadLinkedWorktreeGitDirs(commonDir)
	var (
		entries       []WorktreeAdminEntry
		cur           WorktreeAdminEntry
		hasPath, bare bool
		idx           int
	)
	flush := func() {
		if !hasPath {
			return
		}
		isMain := idx == 0
		idx++
		reset := func() { hasPath, bare, cur = false, false, WorktreeAdminEntry{} }
		if bare {
			reset()
			return
		}
		if canon, err := filepath.EvalSymlinks(cur.Path); err == nil {
			cur.Path = canon
		}
		if isMain && cur.Path == commonDir {
			wtPath, ok := resolveCoreWorktree(ctx, commonDir, limits)
			if !ok {
				reset()
				return
			}
			cur.Path = wtPath
		}
		switch {
		case cur.Path == candRoot:
			g := candGitDir
			cur.GitDir = &g
		case isMain:
			g := commonDir
			cur.GitDir = &g
		default:
			if g, ok := linkedGitDirs[cur.Path]; ok {
				cp := g
				cur.GitDir = &cp
			}
		}
		entries = append(entries, cur)
		reset()
	}

	for _, field := range bytes.Split(raw, []byte{0}) {
		if len(field) == 0 {
			flush()
			if len(entries) > limits.MaxRecords {
				return entries
			}
			continue
		}
		line := string(field)
		switch {
		case strings.HasPrefix(line, "worktree "):
			cur.Path = strings.TrimPrefix(line, "worktree ")
			hasPath = true
		case strings.HasPrefix(line, "HEAD "):
			if h := strings.TrimPrefix(line, "HEAD "); !isAllZeroOid(h) {
				if oid, err := ParseGitOid(h); err == nil {
					cur.Head = &oid
				}
			}
		case strings.HasPrefix(line, "branch "):
			b := strings.TrimPrefix(line, "branch ")
			cur.Branch = &b
		case line == "detached":
			cur.Detached = true
		case line == "bare":
			bare = true
		case line == "locked" || strings.HasPrefix(line, "locked "):
			cur.Locked = true
		case line == "prunable" || strings.HasPrefix(line, "prunable "):
			cur.Prunable = true
		}
	}
	flush()
	return entries
}

func resolveCoreWorktree(ctx context.Context, commonDir string, limits ProbeLimits) (string, bool) {
	out, err := runOp(ctx, commonDir, GitProbeOp{Kind: OpConfigCoreWorktree}, limits)
	if err != nil || out.timedOut || out.truncated || !out.hasCode || out.code != 0 || !utf8.Valid(out.stdout) {
		return "", false
	}
	val := strings.TrimRight(string(out.stdout), "\r\n")
	if val == "" {
		return "", false
	}
	p := absolutizePath(commonDir, val)
	if canon, err := filepath.EvalSymlinks(p); err == nil {
		p = canon
	}
	return p, true
}

func loadLinkedWorktreeGitDirs(commonDir string) map[string]string {
	wtRoot := filepath.Join(commonDir, "worktrees")
	dirEntries, err := os.ReadDir(wtRoot)
	if err != nil {
		return nil
	}
	out := make(map[string]string, len(dirEntries))
	for _, de := range dirEntries {
		if !de.IsDir() {
			continue
		}
		adminDir := filepath.Join(wtRoot, de.Name())
		raw, err := os.ReadFile(filepath.Join(adminDir, "gitdir"))
		if err != nil {
			continue
		}
		target := strings.TrimRight(string(raw), "\r\n")
		if target == "" {
			continue
		}
		wtPath := filepath.Clean(filepath.Dir(absolutizePath(adminDir, target)))
		if canon, err := filepath.EvalSymlinks(wtPath); err == nil {
			wtPath = canon
		}
		if canon, err := filepath.EvalSymlinks(adminDir); err == nil {
			adminDir = canon
		}
		out[wtPath] = adminDir
	}
	return out
}

func absolutizePath(cwd, value string) string {
	if filepath.IsAbs(value) {
		return filepath.Clean(value)
	}
	return filepath.Join(cwd, value)
}

type DefaultGitProbe struct{}

func (DefaultGitProbe) LocateWorkspace(ctx context.Context, cwd string) (WorkspaceGitLocation, error) {
	loc, err := LocateWorkspaceGit(ctx, cwd)
	if err != nil {
		return WorkspaceGitLocation{}, err
	}
	if loc == nil {
		return WorkspaceGitLocation{}, &ProbeUnavailableError{Reason: ReasonNonGit}
	}
	return *loc, nil
}
