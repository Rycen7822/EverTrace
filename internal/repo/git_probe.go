package repo

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"evertrace/internal/canonical"
)

// ProbeLimits bounds stdout, stderr, record count, untracked paths, diff size,
// and wall-clock execution duration for read-only Git probe operations.
type ProbeLimits struct {
	MaxStdoutBytes    int
	MaxStderrBytes    int
	MaxRecords        int
	MaxUntrackedPaths int
	MaxDiffBytes      int
	MaxDuration       time.Duration
}

// DefaultProbeLimits returns the authoritative default resource caps.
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
	if l.MaxStdoutBytes <= 0 ||
		l.MaxStderrBytes <= 0 ||
		l.MaxRecords <= 0 ||
		l.MaxUntrackedPaths <= 0 ||
		l.MaxDiffBytes <= 0 ||
		l.MaxDuration <= 0 {
		return ErrInvalidInput
	}
	return nil
}

// GitOid is a validated 40-char (SHA-1) or 64-char (SHA-256) lowercase hex OID.
// Closed probe operations only accept GitOid for revision arguments, making
// option injection (e.g. `--upload-pack=...`) unexpressible.
type GitOid struct {
	value string
}

func ParseGitOid(value string) (GitOid, error) {
	if len(value) != 40 && len(value) != 64 {
		return GitOid{}, ErrInvalidInput
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return GitOid{}, ErrInvalidInput
		}
	}
	return GitOid{value: value}, nil
}

func (o GitOid) String() string { return o.value }
func (o GitOid) IsZero() bool   { return o.value == "" }

// ValidatedRelativeGitPath is a strict relative pathspec forbidding `.`, `..`,
// `.git` at any depth, absolute paths, empty segments, and control characters.
type ValidatedRelativeGitPath struct {
	value string
}

func ParseValidatedRelativeGitPath(rel string) (ValidatedRelativeGitPath, error) {
	if rel == "" || len(rel) > maxLocatorBytes || rel[0] == '/' || rel[len(rel)-1] == '/' || strings.Contains(rel, "//") {
		return ValidatedRelativeGitPath{}, ErrInvalidInput
	}
	if !utf8.ValidString(rel) {
		return ValidatedRelativeGitPath{}, ErrInvalidInput
	}
	for _, r := range rel {
		if unicode.IsControl(r) {
			return ValidatedRelativeGitPath{}, ErrInvalidInput
		}
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." || seg == ".git" {
			return ValidatedRelativeGitPath{}, ErrInvalidInput
		}
	}
	return ValidatedRelativeGitPath{value: rel}, nil
}

func (p ValidatedRelativeGitPath) String() string { return p.value }
func (p ValidatedRelativeGitPath) IsZero() bool   { return p.value == "" }

// GitProbeOpKind is the closed enumeration of all 16 read-only Git probe ops.
type GitProbeOpKind uint8

const (
	OpRevParseIdentity GitProbeOpKind = iota + 1
	OpRevParseAdminDirs
	OpStatusPorcelainV2Branch
	OpStatusPorcelainV2
	OpMergeBase
	OpMergeBaseIsAncestor
	OpCatFileBatchCheck
	OpDiffRawRange
	OpLsFilesStage
	OpLsFilesStagePath
	OpLsTreeHeadPath
	OpLsFilesOthersStandard
	OpLsFilesOthersIncludingIgnored
	OpLsFilesOthersIgnoredOnly
	OpDiffBinary
	OpDiffCachedBinary
)

// GitProbeOp represents one closed, read-only Git invocation.
// Argv() is the single audited argv builder for the entire package.
type GitProbeOp struct {
	Kind       GitProbeOpKind
	Previous   GitOid
	Current    GitOid
	Ancestor   GitOid
	Descendant GitOid
	Oid        GitOid
	Base       GitOid
	Tip        GitOid
	Path       ValidatedRelativeGitPath
}

// Argv builds the exact argument vector for a closed read-only Git operation.
// It NEVER invokes a shell and ALWAYS starts with `--no-pager`.
func (op GitProbeOp) Argv() ([]string, error) {
	switch op.Kind {
	case OpRevParseIdentity:
		return []string{
			"--no-pager", "rev-parse",
			"--is-inside-work-tree", "--show-toplevel", "--git-dir", "--git-common-dir", "--show-object-format",
		}, nil
	case OpRevParseAdminDirs:
		return []string{"--no-pager", "rev-parse", "--git-dir", "--git-common-dir"}, nil
	case OpStatusPorcelainV2Branch:
		return []string{"--no-pager", "status", "--porcelain=v2", "-z", "--branch", "--untracked-files=all"}, nil
	case OpStatusPorcelainV2:
		return []string{"--no-pager", "status", "--porcelain=v2", "-z", "--untracked-files=all"}, nil
	case OpMergeBase:
		if op.Previous.IsZero() || op.Current.IsZero() {
			return nil, ErrInvalidInput
		}
		return []string{"--no-pager", "merge-base", op.Previous.String(), op.Current.String()}, nil
	case OpMergeBaseIsAncestor:
		if op.Ancestor.IsZero() || op.Descendant.IsZero() {
			return nil, ErrInvalidInput
		}
		return []string{"--no-pager", "merge-base", "--is-ancestor", op.Ancestor.String(), op.Descendant.String()}, nil
	case OpCatFileBatchCheck:
		if op.Oid.IsZero() {
			return nil, ErrInvalidInput
		}
		return []string{"--no-pager", "cat-file", "--batch-check"}, nil
	case OpDiffRawRange:
		if op.Base.IsZero() || op.Tip.IsZero() {
			return nil, ErrInvalidInput
		}
		return []string{"--no-pager", "diff", "--raw", "-z", "--no-ext-diff", "--no-textconv", op.Base.String(), op.Tip.String()}, nil
	case OpLsFilesStage:
		return []string{"--no-pager", "ls-files", "--stage", "-z"}, nil
	case OpLsFilesStagePath:
		if op.Path.IsZero() {
			return nil, ErrInvalidInput
		}
		return []string{"--no-pager", "ls-files", "--stage", "-z", "--", op.Path.String()}, nil
	case OpLsTreeHeadPath:
		if op.Path.IsZero() {
			return nil, ErrInvalidInput
		}
		return []string{"--no-pager", "ls-tree", "-z", "HEAD", "--", op.Path.String()}, nil
	case OpLsFilesOthersStandard:
		return []string{"--no-pager", "ls-files", "--others", "-z", "--exclude-standard"}, nil
	case OpLsFilesOthersIncludingIgnored:
		return []string{"--no-pager", "ls-files", "--others", "-z"}, nil
	case OpLsFilesOthersIgnoredOnly:
		return []string{"--no-pager", "ls-files", "--others", "--ignored", "-z", "--exclude-standard"}, nil
	case OpDiffBinary:
		return []string{"--no-pager", "diff", "--binary", "--no-ext-diff", "--no-textconv"}, nil
	case OpDiffCachedBinary:
		return []string{"--no-pager", "diff", "--cached", "--binary", "--no-ext-diff", "--no-textconv"}, nil
	default:
		return nil, ErrInvalidInput
	}
}

func (op GitProbeOp) stdoutLimit(limits ProbeLimits) int {
	switch op.Kind {
	case OpDiffRawRange, OpDiffBinary, OpDiffCachedBinary:
		return limits.MaxDiffBytes
	default:
		return limits.MaxStdoutBytes
	}
}

func (op GitProbeOp) stdinBytes() []byte {
	if op.Kind == OpCatFileBatchCheck && !op.Oid.IsZero() {
		return []byte(op.Oid.String() + "\n")
	}
	return nil
}

// HermeticGitEnv returns the exact 12 environment variables for isolated
// read-only Git execution, clearing all inherited env and blocking locks,
// lazy fetches, external protocols, global/system configs, and pagers.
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
		st, err := os.Stat(candidate)
		if err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", &ProbeUnavailableError{Reason: ReasonSpawnFailed}
}

// ProbeField identifies a probe output field that may be omitted.
type ProbeField string

const (
	ProbeFieldHeadOid             ProbeField = "head_oid"
	ProbeFieldTreeOid             ProbeField = "tree_oid"
	ProbeFieldBranchRef           ProbeField = "branch_ref"
	ProbeFieldTrackedDiff         ProbeField = "tracked_diff"
	ProbeFieldIndex               ProbeField = "index"
	ProbeFieldUntrackedManifest   ProbeField = "untracked_manifest"
	ProbeFieldRefTips             ProbeField = "ref_tips"
	ProbeFieldWorktreeList        ProbeField = "worktree_list"
	ProbeFieldRemoteFingerprints  ProbeField = "remote_fingerprints"
	ProbeFieldCommonDirFilesystem ProbeField = "common_dir_filesystem"
	ProbeFieldContinuityAncestry  ProbeField = "continuity_ancestry"
)

func (f ProbeField) SnapshotField() (SnapshotField, bool) {
	switch f {
	case ProbeFieldHeadOid:
		return FieldHeadOid, true
	case ProbeFieldTreeOid:
		return FieldTreeOid, true
	case ProbeFieldBranchRef:
		return FieldBranchRef, true
	case ProbeFieldTrackedDiff:
		return FieldTrackedDiffDigest, true
	case ProbeFieldIndex:
		return FieldIndexDigest, true
	case ProbeFieldUntrackedManifest:
		return FieldUntrackedManifestDigest, true
	default:
		return "", false
	}
}

// ProbeOmission records a missing probe field and its closed reason.
type ProbeOmission struct {
	Field  ProbeField
	Reason ProbeUnavailableReason
}

// RefTip pairs a full ref name (e.g. `refs/heads/main`) with its target OID.
type RefTip struct {
	Name string
	Oid  GitOid
}

// WorktreeAdminEntry represents one worktree discovered from Git admin metadata.
type WorktreeAdminEntry struct {
	Path     string
	GitDir   *string
	Head     *GitOid
	Branch   *string
	Detached bool
	Locked   bool
	Prunable bool
}

// AdminPathProbe records whether a known worktree admin directory exists on disk.
type AdminPathProbe struct {
	Path    string
	Present bool
}

// GitProbeEvidence is the complete structured output of one read-only Git probe.
type GitProbeEvidence struct {
	ProbeSchemaVersion      uint32
	CandidatePath           string
	OccurredAtUs            int64
	EvidenceRefs            []string
	UnavailableReason       *ProbeUnavailableReason
	WorktreeRoot            *string
	WorktreeRootFilesystem  *FilesystemIdentity
	GitDir                  *string
	CommonDir               *string
	CommonDirFilesystem     *FilesystemIdentity
	ObjectFormat            GitObjectFormat
	HeadOid                 *GitOid
	HeadAncestors           []GitOid
	HeadDescendants         []GitOid
	BranchRef               *string
	DetachedHead            *bool
	TreeOid                 *GitOid
	TrackedDiffDigest       *string
	IndexDigest             *string
	UntrackedManifestDigest *string
	RefTips                 []RefTip
	WorktreeEntries         []WorktreeAdminEntry
	WorktreeListComplete    bool
	RemoteFingerprints      []string
	GitOperation            GitOperation
	AdminPathProbes         []AdminPathProbe
	Omissions               []ProbeOmission
}

func unavailableEvidence(candidatePath string, occurredAtUs int64, refs []string, reason ProbeUnavailableReason) GitProbeEvidence {
	r := reason
	return GitProbeEvidence{
		ProbeSchemaVersion: GitProbeSchemaVersion,
		CandidatePath:      candidatePath,
		OccurredAtUs:       occurredAtUs,
		EvidenceRefs:       slices.Clone(refs),
		UnavailableReason:  &r,
		GitOperation:       GitOpNone,
	}
}

// RecoveryGitCaptureItem identifies one artifact collected by recovery pre-mutation git capture.
type RecoveryGitCaptureItem string

const (
	CaptureItemWorktreeStatus    RecoveryGitCaptureItem = "worktree_status"
	CaptureItemTrackedDiff       RecoveryGitCaptureItem = "tracked_diff"
	CaptureItemIndexDiff         RecoveryGitCaptureItem = "index_diff"
	CaptureItemIndexEntries      RecoveryGitCaptureItem = "index_entries"
	CaptureItemUntrackedManifest RecoveryGitCaptureItem = "untracked_manifest"
)

// RecoveryGitCaptureOmission records an omitted recovery git capture item.
type RecoveryGitCaptureOmission struct {
	Item   RecoveryGitCaptureItem
	Reason ProbeUnavailableReason
}

// RecoveryGitCaptureEvidence holds raw git outputs and raw byte paths (supporting
// non-UTF-8 Linux filenames) collected for recovery bundle fencing.
type RecoveryGitCaptureEvidence struct {
	Fingerprint    string
	TrackedDiff    []byte
	HasTrackedDiff bool
	IndexDiff      []byte
	HasIndexDiff   bool
	IndexEntries   []byte
	HasIndexEntry  bool
	UntrackedPaths [][]byte
	Omissions      []RecoveryGitCaptureOmission
}

// GitAdminIdentity pins a Git admin directory's inode, owner, and mode.
type GitAdminIdentity struct {
	Filesystem FilesystemIdentity
	Owner      uint32
	Mode       uint32
}

// GitTreeEntryProof captures a single HEAD blob entry from `git ls-tree`.
type GitTreeEntryProof struct {
	Mode       string
	ObjectKind string
	Oid        GitOid
}

// GitIndexEntryProof captures a single stage-0 index entry from `git ls-files --stage`.
type GitIndexEntryProof struct {
	Mode  string
	Oid   GitOid
	Stage uint8
}

// AffectedPathGitProof proves HEAD/index/admin stability around supervised patch application.
type AffectedPathGitProof struct {
	HeadEntry         GitTreeEntryProof
	IndexEntry        GitIndexEntryProof
	GitDir            string
	GitDirIdentity    GitAdminIdentity
	CommonDir         string
	CommonDirIdentity GitAdminIdentity
}

// PinnedDir pins a directory via O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC and
// exposes `/proc/<pid>/fd/<fd>` as an ABA-immune subprocess working directory.
type PinnedDir struct {
	mu       sync.Mutex
	fd       int
	procPath string
	identity FilesystemIdentity
	closed   bool
}

// OpenPinnedDir opens path without following symlinks and verifies its (dev, ino).
func OpenPinnedDir(path string, expected FilesystemIdentity) (*PinnedDir, error) {
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return nil, ErrInvalidInput
	}
	var fd int
	var err error
	for {
		fd, err = unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		return nil, ErrInvalidInput
	}
	var st unix.Stat_t
	for {
		err = unix.Fstat(fd, &st)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Dev != expected.Device || st.Ino != expected.Inode {
		_ = unix.Close(fd)
		return nil, ErrInvalidInput
	}
	p := &PinnedDir{
		fd:       fd,
		procPath: fmt.Sprintf("/proc/%d/fd/%d", os.Getpid(), fd),
		identity: expected,
	}
	if err := p.Validate(); err != nil {
		_ = p.Close()
		return nil, err
	}
	return p, nil
}

// ProcPath returns the `/proc/<pid>/fd/<n>` path referencing the pinned inode.
func (p *PinnedDir) ProcPath() string { return p.procPath }

// Identity returns the pinned directory's (dev, ino).
func (p *PinnedDir) Identity() FilesystemIdentity { return p.identity }

// Validate checks that the pinned fd has not been unlinked (` (deleted)`) and
// still matches its expected (dev, ino).
func (p *PinnedDir) Validate() error {
	if p == nil {
		return ErrInvalidInput
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.fd < 0 {
		return ErrInvalidInput
	}
	return validatePinnedCwd(p.procPath, p.identity)
}

// Close releases the pinned directory file descriptor.
func (p *PinnedDir) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil
	}
	p.closed = true
	fd := p.fd
	p.fd = -1
	if fd >= 0 {
		return unix.Close(fd)
	}
	return nil
}

func validatePinnedCwd(procPath string, expected FilesystemIdentity) error {
	prefix := fmt.Sprintf("/proc/%d/fd/", os.Getpid())
	suffix, ok := strings.CutPrefix(procPath, prefix)
	if !ok || suffix == "" {
		return ErrInvalidInput
	}
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return ErrInvalidInput
		}
	}
	fdNum, err := strconv.Atoi(suffix)
	if err != nil || strconv.Itoa(fdNum) != suffix {
		return ErrInvalidInput
	}
	link, err := os.Readlink(procPath)
	if err != nil || strings.HasSuffix(link, " (deleted)") {
		return ErrInvalidInput
	}
	var st unix.Stat_t
	for {
		err = unix.Stat(procPath, &st)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Dev != expected.Device || st.Ino != expected.Inode {
		return ErrInvalidInput
	}
	return nil
}

type commandOutput struct {
	code      int
	hasCode   bool
	stdout    []byte
	truncated bool
	timedOut  bool
}

func effectiveContext(ctx context.Context, maxDuration time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, maxDuration)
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
	gitBin, binErr := resolveHermeticGitBinary()
	if binErr != nil {
		return commandOutput{}, &ProbeUnavailableError{Reason: ReasonSpawnFailed}
	}

	runCtx, cancel := effectiveContext(ctx, limits.MaxDuration)
	defer cancel()
	if runCtx.Err() != nil {
		return commandOutput{}, &ProbeUnavailableError{Reason: ReasonTimeout}
	}

	cmd := exec.Command(gitBin, argv...)
	cmd.Dir = cwd
	cmd.Env = HermeticGitEnv()
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return commandOutput{}, &ProbeUnavailableError{Reason: ReasonSpawnFailed}
	}
	stderrPipe, err := cmd.StderrPipe()
	if err != nil {
		return commandOutput{}, &ProbeUnavailableError{Reason: ReasonSpawnFailed}
	}
	stdinData := op.stdinBytes()
	var stdinPipe io.WriteCloser
	if stdinData != nil {
		stdinPipe, err = cmd.StdinPipe()
		if err != nil {
			return commandOutput{}, &ProbeUnavailableError{Reason: ReasonSpawnFailed}
		}
	}

	if err := cmd.Start(); err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
			return commandOutput{}, &ProbeUnavailableError{Reason: ReasonPermissionDenied}
		}
		return commandOutput{}, &ProbeUnavailableError{Reason: ReasonSpawnFailed}
	}

	pid := cmd.Process.Pid
	killGroup := func() {
		if pid > 0 {
			_ = unix.Kill(-pid, unix.SIGKILL)
		}
		_ = cmd.Process.Kill()
	}

	var (
		truncated atomic.Bool
		timedOut  atomic.Bool
		done      = make(chan struct{})
	)
	go func() {
		select {
		case <-runCtx.Done():
			timedOut.Store(true)
			killGroup()
		case <-done:
		}
	}()

	var (
		stdoutBytes []byte
		wg          sync.WaitGroup
	)
	stdoutLimit := op.stdoutLimit(limits)
	wg.Add(2)
	go func() {
		defer wg.Done()
		stdoutBytes = readBoundedPipe(stdoutPipe, stdoutLimit, &truncated, killGroup)
	}()
	go func() {
		defer wg.Done()
		_ = readBoundedPipe(stderrPipe, limits.MaxStderrBytes, &truncated, killGroup)
	}()

	stdinErrCh := make(chan error, 1)
	if stdinPipe != nil {
		go func() {
			_, werr := stdinPipe.Write(stdinData)
			cerr := stdinPipe.Close()
			if werr != nil {
				stdinErrCh <- werr
				return
			}
			stdinErrCh <- cerr
		}()
	} else {
		stdinErrCh <- nil
	}

	stdinErr := <-stdinErrCh
	if stdinErr != nil && !truncated.Load() && !timedOut.Load() {
		killGroup()
	}

	wg.Wait()
	waitErr := cmd.Wait()
	close(done)

	out := commandOutput{
		stdout:    stdoutBytes,
		truncated: truncated.Load(),
		timedOut:  timedOut.Load(),
	}
	if waitErr == nil {
		out.code = 0
		out.hasCode = true
	} else {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Exited() {
				out.code = ws.ExitStatus()
				out.hasCode = true
			}
		} else if !out.truncated && !out.timedOut {
			return commandOutput{}, &ProbeUnavailableError{Reason: ReasonSpawnFailed}
		}
	}
	if stdinErr != nil && !out.truncated && !out.timedOut && (!out.hasCode || out.code == 0) {
		return commandOutput{}, &ProbeUnavailableError{Reason: ReasonSpawnFailed}
	}
	return out, nil
}

func readBoundedPipe(r io.Reader, limit int, truncated *atomic.Bool, onTruncate func()) []byte {
	var out []byte
	buf := make([]byte, 8192)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			rem := limit - len(out)
			if n > rem {
				if rem > 0 {
					out = append(out, buf[:rem]...)
				}
				if truncated.CompareAndSwap(false, true) && onTruncate != nil {
					onTruncate()
				}
				_, _ = io.Copy(io.Discard, r)
				return out
			}
			out = append(out, buf[:n]...)
		}
		if err != nil {
			return out
		}
	}
}

type batchCheckPresence uint8

const (
	batchMissing batchCheckPresence = iota + 1
	batchCommit
	batchNonCommit
)

func parseBatchCheckPresence(stdout []byte, oid GitOid) (batchCheckPresence, bool) {
	if !utf8.Valid(stdout) {
		return 0, false
	}
	text := string(stdout)
	text = strings.TrimSuffix(text, "\n")
	if text == "" || strings.ContainsRune(text, '\n') || strings.ContainsRune(text, '\r') {
		return 0, false
	}
	fields := strings.Split(text, " ")
	if len(fields) < 2 || fields[0] != oid.String() {
		return 0, false
	}
	if fields[1] == "missing" {
		if len(fields) != 2 {
			return 0, false
		}
		return batchMissing, true
	}
	if len(fields) != 3 || fields[2] == "" {
		return 0, false
	}
	for i := 0; i < len(fields[2]); i++ {
		if fields[2][i] < '0' || fields[2][i] > '9' {
			return 0, false
		}
	}
	if fields[1] == "commit" {
		return batchCommit, true
	}
	return batchNonCommit, true
}

func classifyBatchCheckOutput(out commandOutput, oid GitOid) (batchCheckPresence, *ProbeUnavailableError) {
	if out.timedOut {
		return 0, &ProbeUnavailableError{Reason: ReasonTimeout}
	}
	if out.truncated {
		return 0, &ProbeUnavailableError{Reason: ReasonOutputLimitExceeded}
	}
	if !out.hasCode || out.code != 0 {
		return 0, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	presence, ok := parseBatchCheckPresence(out.stdout, oid)
	if !ok {
		return 0, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	return presence, nil
}

// classifyMergeBaseOutput strictly maps exit code 0 -> StatusAncestor,
// exit code 1 -> StatusNotAncestor, and EVERY other exit code (including 128)
// or timeout/truncation -> ProbeUnavailableError (NEVER StatusNotAncestor!).
func classifyMergeBaseOutput(out commandOutput) (AncestorStatus, *ProbeUnavailableError) {
	if out.timedOut {
		return 0, &ProbeUnavailableError{Reason: ReasonTimeout}
	}
	if out.truncated {
		return 0, &ProbeUnavailableError{Reason: ReasonOutputLimitExceeded}
	}
	if !out.hasCode {
		return 0, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	switch out.code {
	case 0:
		return StatusAncestor, nil
	case 1:
		return StatusNotAncestor, nil
	default:
		return 0, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
}

func classifyContinuityBase(out commandOutput) (*GitOid, *ProbeUnavailableError) {
	if out.timedOut {
		return nil, &ProbeUnavailableError{Reason: ReasonTimeout}
	}
	if out.truncated {
		return nil, &ProbeUnavailableError{Reason: ReasonOutputLimitExceeded}
	}
	if !out.hasCode {
		return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	switch out.code {
	case 0:
		text := strings.TrimSuffix(string(out.stdout), "\n")
		if len(text) == len(out.stdout) {
			return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
		}
		oid, err := ParseGitOid(text)
		if err != nil {
			return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
		}
		return &oid, nil
	case 1:
		if len(out.stdout) == 0 {
			return nil, nil
		}
		return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	default:
		return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
}

// ProbeIsAncestor executes `git merge-base --is-ancestor` hermetically.
// Exit 0 -> StatusAncestor; Exit 1 -> StatusNotAncestor; Exit 128 or any error -> error!
func ProbeIsAncestor(
	ctx context.Context,
	repositoryPath string,
	ancestor GitOid,
	descendant GitOid,
	limits ProbeLimits,
) (AncestorStatus, error) {
	if err := limits.Validate(); err != nil {
		return 0, err
	}
	if !filepath.IsAbs(repositoryPath) || ancestor.IsZero() || descendant.IsZero() {
		return 0, ErrInvalidInput
	}
	out, perr := runOp(ctx, repositoryPath, GitProbeOp{
		Kind:       OpMergeBaseIsAncestor,
		Ancestor:   ancestor,
		Descendant: descendant,
	}, limits)
	if perr != nil {
		return 0, perr
	}
	status, cerr := classifyMergeBaseOutput(out)
	if cerr != nil {
		return 0, cerr
	}
	return status, nil
}

// ProbePatchEquivalence compares `diff --raw -z` digests of two commit ranges,
// returning `("patch:<hex>", true, nil)` when both ranges succeed and match.
func ProbePatchEquivalence(
	ctx context.Context,
	repositoryPath string,
	baseA, tipA, baseB, tipB GitOid,
	limits ProbeLimits,
) (string, bool, error) {
	if err := limits.Validate(); err != nil {
		return "", false, err
	}
	if !filepath.IsAbs(repositoryPath) || baseA.IsZero() || tipA.IsZero() || baseB.IsZero() || tipB.IsZero() {
		return "", false, ErrInvalidInput
	}
	digestOf := func(base, tip GitOid) (string, bool) {
		out, perr := runOp(ctx, repositoryPath, GitProbeOp{
			Kind: OpDiffRawRange,
			Base: base,
			Tip:  tip,
		}, limits)
		if perr != nil || !out.hasCode || out.code != 0 || out.truncated || out.timedOut {
			return "", false
		}
		d, err := canonical.SHA256(patchEquivalenceTag, 1, canonical.Bytes(out.stdout))
		if err != nil {
			return "", false
		}
		return hex.EncodeToString(d[:]), true
	}
	first, okA := digestOf(baseA, tipA)
	second, okB := digestOf(baseB, tipB)
	if okA && okB && first == second {
		return "patch:" + first, true, nil
	}
	return "", false, nil
}

// ProbeRepository runs the full closed read-only Git probe against candidatePath.
func ProbeRepository(
	ctx context.Context,
	candidatePath string,
	trust HostTrustDecision,
	evidenceRefs []string,
	occurredAtUs int64,
	limits ProbeLimits,
	knownAdminPaths []string,
	knownHeadOids []GitOid,
) (GitProbeEvidence, error) {
	return probeRepositoryImpl(ctx, candidatePath, nil, "", trust, evidenceRefs, occurredAtUs, limits, knownAdminPaths, knownHeadOids, false)
}

// ProbeRepositoryIdentity probes repository identity only (skips working-tree content).
func ProbeRepositoryIdentity(
	ctx context.Context,
	candidatePath string,
	evidenceRefs []string,
	occurredAtUs int64,
	limits ProbeLimits,
	knownHeadOids []GitOid,
) (GitProbeEvidence, error) {
	return probeRepositoryImpl(ctx, candidatePath, nil, "", HostTrustUnknown, evidenceRefs, occurredAtUs, limits, nil, knownHeadOids, true)
}

// ProbeRepositoryPinned runs the probe anchored at an ABA-immune PinnedDir.
func ProbeRepositoryPinned(
	ctx context.Context,
	pinned *PinnedDir,
	logicalTargetPath string,
	trust HostTrustDecision,
	evidenceRefs []string,
	occurredAtUs int64,
	limits ProbeLimits,
	knownAdminPaths []string,
	knownHeadOids []GitOid,
) (GitProbeEvidence, error) {
	if err := pinned.Validate(); err != nil {
		return GitProbeEvidence{}, ErrInvalidInput
	}
	if !filepath.IsAbs(logicalTargetPath) {
		return GitProbeEvidence{}, ErrInvalidInput
	}
	return probeRepositoryImpl(ctx, pinned.ProcPath(), pinned, logicalTargetPath, trust, evidenceRefs, occurredAtUs, limits, knownAdminPaths, knownHeadOids, false)
}

func probeRepositoryImpl(
	ctx context.Context,
	candidatePath string,
	pinned *PinnedDir,
	logicalTargetPath string,
	trust HostTrustDecision,
	evidenceRefs []string,
	occurredAtUs int64,
	limits ProbeLimits,
	knownAdminPaths []string,
	knownHeadOids []GitOid,
	identityOnly bool,
) (GitProbeEvidence, error) {
	if err := limits.Validate(); err != nil {
		return GitProbeEvidence{}, err
	}
	if occurredAtUs < 0 || len(evidenceRefs) == 0 || !filepath.IsAbs(candidatePath) {
		return GitProbeEvidence{}, ErrInvalidInput
	}
	runCtx, cancel := effectiveContext(ctx, limits.MaxDuration)
	defer cancel()

	logicalCandidate := candidatePath
	if pinned != nil {
		logicalCandidate = logicalTargetPath
	}

	if !identityOnly && !trust.PermitsContentProbe() {
		return unavailableEvidence(logicalCandidate, occurredAtUs, evidenceRefs, ReasonTrustDenied), nil
	}

	var (
		fi  os.FileInfo
		err error
	)
	if pinned != nil {
		fi, err = os.Stat(candidatePath)
	} else {
		fi, err = os.Lstat(candidatePath)
	}
	if err != nil {
		return unavailableEvidence(logicalCandidate, occurredAtUs, evidenceRefs, mapFSError(err)), nil
	}
	if !fi.IsDir() {
		return unavailableEvidence(logicalCandidate, occurredAtUs, evidenceRefs, ReasonNonGit), nil
	}

	commandCwd := candidatePath
	if pinned == nil {
		canon, err := filepath.EvalSymlinks(candidatePath)
		if err != nil {
			return unavailableEvidence(logicalCandidate, occurredAtUs, evidenceRefs, mapFSError(err)), nil
		}
		commandCwd = canon
	}

	adminProbes := make([]AdminPathProbe, 0, len(knownAdminPaths))
	for _, p := range knownAdminPaths {
		_, statErr := os.Stat(p)
		adminProbes = append(adminProbes, AdminPathProbe{
			Path:    p,
			Present: statErr == nil,
		})
	}
	evidence := GitProbeEvidence{
		ProbeSchemaVersion:   GitProbeSchemaVersion,
		CandidatePath:        logicalCandidate,
		OccurredAtUs:         occurredAtUs,
		EvidenceRefs:         slices.Clone(evidenceRefs),
		WorktreeListComplete: true,
		GitOperation:         GitOpNone,
		AdminPathProbes:      adminProbes,
	}

	idOut, idErr := runOp(runCtx, commandCwd, GitProbeOp{Kind: OpRevParseIdentity}, limits)
	if idErr != nil {
		r := idErr.Reason
		evidence.UnavailableReason = &r
		return evidence, nil
	}
	if idOut.timedOut {
		r := ReasonTimeout
		evidence.UnavailableReason = &r
		return evidence, nil
	}
	if idOut.truncated {
		r := ReasonCorruptAdminMetadata
		evidence.UnavailableReason = &r
		return evidence, nil
	}
	if !idOut.hasCode || idOut.code != 0 {
		hasSigns, signErr := WorkspaceHasGitSigns(runCtx, commandCwd)
		var r ProbeUnavailableReason
		if signErr != nil {
			var pue *ProbeUnavailableError
			if errors.As(signErr, &pue) {
				r = pue.Reason
			} else {
				r = ReasonCorruptAdminMetadata
			}
		} else if !hasSigns && idOut.hasCode && idOut.code == 128 {
			r = ReasonNonGit
		} else {
			r = ReasonCorruptAdminMetadata
		}
		evidence.UnavailableReason = &r
		return evidence, nil
	}

	if !utf8.Valid(idOut.stdout) {
		r := ReasonCorruptAdminMetadata
		evidence.UnavailableReason = &r
		return evidence, nil
	}
	lines := splitLines(string(idOut.stdout))
	if len(lines) != 5 || lines[0] != "true" {
		r := ReasonCorruptAdminMetadata
		evidence.UnavailableReason = &r
		return evidence, nil
	}

	wtRoot := lines[1]
	evidence.WorktreeRoot = &wtRoot
	wtFS, fsErr := filesystemIdentity(wtRoot)
	if fsErr != nil {
		r := ReasonPathMissing
		evidence.UnavailableReason = &r
		return evidence, nil
	}
	evidence.WorktreeRootFilesystem = &wtFS

	logicalBase := ""
	if pinned != nil {
		logicalBase = logicalTargetPath
	}
	gitDirPath := pinnedAbsolutize(commandCwd, logicalBase, lines[2])
	commonDirPath := pinnedAbsolutize(commandCwd, logicalBase, lines[3])
	if canon, err := filepath.EvalSymlinks(gitDirPath); err == nil {
		gitDirPath = canon
	}
	if canon, err := filepath.EvalSymlinks(commonDirPath); err == nil {
		commonDirPath = canon
	}
	evidence.GitDir = &gitDirPath
	evidence.CommonDir = &commonDirPath

	objFmt, err := ParseGitObjectFormat(lines[4])
	if err != nil {
		r := ReasonCorruptAdminMetadata
		evidence.UnavailableReason = &r
		return evidence, nil
	}
	evidence.ObjectFormat = objFmt

	if commonFS, err := filesystemIdentity(commonDirPath); err != nil {
		evidence.Omissions = append(evidence.Omissions, ProbeOmission{
			Field:  ProbeFieldCommonDirFilesystem,
			Reason: err.Reason,
		})
	} else {
		evidence.CommonDirFilesystem = &commonFS
	}

	refMap := readRefsFromDisk(commonDirPath, limits, &evidence)
	head, headErr := readHeadFromDisk(gitDirPath, refMap)
	if headErr != nil {
		r := headErr.Reason
		evidence.UnavailableReason = &r
		return evidence, nil
	}
	evidence.HeadOid = head.oid
	evidence.BranchRef = head.branch
	detached := head.detached
	evidence.DetachedHead = &detached

	readRemotesFromDisk(commonDirPath, limits, &evidence)
	readWorktreesFromDisk(commonDirPath, gitDirPath, pinned == nil, refMap, limits, &evidence)

	if identityOnly {
		for _, field := range []ProbeField{ProbeFieldTrackedDiff, ProbeFieldIndex, ProbeFieldUntrackedManifest} {
			evidence.Omissions = append(evidence.Omissions, ProbeOmission{
				Field:  field,
				Reason: ReasonTrustDenied,
			})
		}
	} else {
		if err := probeStatusAndVerifyHead(runCtx, commandCwd, limits, &evidence); err != nil {
			return GitProbeEvidence{}, err
		}
		probeGitOperation(runCtx, commandCwd, limits, &evidence)
	}
	probeContinuity(runCtx, commandCwd, limits, &evidence, knownHeadOids)
	return evidence, nil
}

func probeContinuity(
	ctx context.Context,
	cwd string,
	limits ProbeLimits,
	evidence *GitProbeEvidence,
	knownHeadOids []GitOid,
) {
	if evidence.HeadOid == nil {
		return
	}
	head := *evidence.HeadOid
	known := make([]GitOid, 0, len(knownHeadOids))
	seen := make(map[string]struct{}, len(knownHeadOids))
	for _, k := range knownHeadOids {
		if k.IsZero() {
			continue
		}
		if _, dup := seen[k.String()]; !dup {
			seen[k.String()] = struct{}{}
			known = append(known, k)
		}
	}
	slices.SortFunc(known, func(a, b GitOid) int { return strings.Compare(a.String(), b.String()) })
	if len(known) > limits.MaxRecords {
		evidence.Omissions = append(evidence.Omissions, ProbeOmission{
			Field:  ProbeFieldContinuityAncestry,
			Reason: ReasonOutputLimitExceeded,
		})
		known = known[:limits.MaxRecords]
	}

	headVerifiedByStatus := true
	for _, om := range evidence.Omissions {
		if om.Field == ProbeFieldTrackedDiff || om.Field == ProbeFieldIndex {
			headVerifiedByStatus = false
			break
		}
	}

	var ancestors, descendants []GitOid
	for _, knownHead := range known {
		if headVerifiedByStatus && knownHead == head {
			ancestors = append(ancestors, knownHead)
			continue
		}
		out, perr := runOp(ctx, cwd, GitProbeOp{Kind: OpCatFileBatchCheck, Oid: knownHead}, limits)
		if perr != nil {
			evidence.Omissions = append(evidence.Omissions, ProbeOmission{
				Field:  ProbeFieldContinuityAncestry,
				Reason: perr.Reason,
			})
			continue
		}
		presence, cerr := classifyBatchCheckOutput(out, knownHead)
		if cerr != nil {
			evidence.Omissions = append(evidence.Omissions, ProbeOmission{
				Field:  ProbeFieldContinuityAncestry,
				Reason: cerr.Reason,
			})
			continue
		}
		switch presence {
		case batchMissing:
		case batchNonCommit:
			evidence.Omissions = append(evidence.Omissions, ProbeOmission{
				Field:  ProbeFieldContinuityAncestry,
				Reason: ReasonCorruptAdminMetadata,
			})
		case batchCommit:
			mbOut, mbErr := runOp(ctx, cwd, GitProbeOp{
				Kind:     OpMergeBase,
				Previous: knownHead,
				Current:  head,
			}, limits)
			if mbErr != nil {
				evidence.Omissions = append(evidence.Omissions, ProbeOmission{
					Field:  ProbeFieldContinuityAncestry,
					Reason: mbErr.Reason,
				})
				continue
			}
			base, bErr := classifyContinuityBase(mbOut)
			if bErr != nil {
				evidence.Omissions = append(evidence.Omissions, ProbeOmission{
					Field:  ProbeFieldContinuityAncestry,
					Reason: bErr.Reason,
				})
				continue
			}
			if base != nil {
				if *base == knownHead {
					ancestors = append(ancestors, knownHead)
				} else if *base == head {
					descendants = append(descendants, knownHead)
				}
			}
		}
	}
	evidence.HeadAncestors = ancestors
	evidence.HeadDescendants = descendants
}

// ProbeRecoveryCapturePinned collects pre-mutation git status, diffs, index entries,
// untracked paths (raw bytes), and the canonical `recovery_fence_fingerprint_v2`
// from a pinned worktree directory.
func ProbeRecoveryCapturePinned(
	ctx context.Context,
	pinned *PinnedDir,
	limits ProbeLimits,
	scope UntrackedCaptureScope,
) (RecoveryGitCaptureEvidence, error) {
	if err := limits.Validate(); err != nil {
		return RecoveryGitCaptureEvidence{}, err
	}
	if err := pinned.Validate(); err != nil {
		return RecoveryGitCaptureEvidence{}, ErrInvalidInput
	}
	runCtx, cancel := effectiveContext(ctx, limits.MaxDuration)
	defer cancel()
	return probeRecoveryCaptureAt(runCtx, pinned.ProcPath(), limits, scope)
}

func probeRecoveryCaptureAt(
	ctx context.Context,
	cwd string,
	limits ProbeLimits,
	scope UntrackedCaptureScope,
) (RecoveryGitCaptureEvidence, error) {
	var ev RecoveryGitCaptureEvidence
	status, hasStatus := captureRecoveryOp(ctx, cwd, GitProbeOp{Kind: OpStatusPorcelainV2}, limits, CaptureItemWorktreeStatus, &ev.Omissions)

	var lsOp GitProbeOp
	switch scope {
	case UntrackedStandardAndIgnored:
		lsOp = GitProbeOp{Kind: OpLsFilesOthersIncludingIgnored}
	case UntrackedIgnoredOnly:
		lsOp = GitProbeOp{Kind: OpLsFilesOthersIgnoredOnly}
	default:
		scope = UntrackedStandard
		lsOp = GitProbeOp{Kind: OpLsFilesOthersStandard}
	}
	untrackedManifest, hasUntracked := captureRecoveryOp(ctx, cwd, lsOp, limits, CaptureItemUntrackedManifest, &ev.Omissions)
	if hasUntracked {
		malformed := (len(untrackedManifest) > 0 && untrackedManifest[len(untrackedManifest)-1] != 0) ||
			bytes.Contains(untrackedManifest, []byte{0, 0})
		trimmed := bytes.TrimSuffix(untrackedManifest, []byte{0})
		var records [][]byte
		if len(trimmed) > 0 {
			for _, rec := range bytes.Split(trimmed, []byte{0}) {
				if len(rec) > 0 {
					records = append(records, rec)
				}
			}
		}
		if len(records) > limits.MaxRecords {
			ev.Omissions = append(ev.Omissions, RecoveryGitCaptureOmission{
				Item:   CaptureItemUntrackedManifest,
				Reason: ReasonOutputLimitExceeded,
			})
		} else {
			if malformed {
				ev.Omissions = append(ev.Omissions, RecoveryGitCaptureOmission{
					Item:   CaptureItemUntrackedManifest,
					Reason: ReasonCorruptAdminMetadata,
				})
			}
			// Deduplicate and sort lexicographically by raw bytes.
			unique := make([][]byte, 0, len(records))
			seen := make(map[string]struct{}, len(records))
			for _, rec := range records {
				k := string(rec)
				if _, dup := seen[k]; !dup {
					seen[k] = struct{}{}
					unique = append(unique, slices.Clone(rec))
				}
			}
			slices.SortFunc(unique, bytes.Compare)
			if len(unique) > limits.MaxUntrackedPaths {
				ev.Omissions = append(ev.Omissions, RecoveryGitCaptureOmission{
					Item:   CaptureItemUntrackedManifest,
					Reason: ReasonOutputLimitExceeded,
				})
			} else {
				ev.UntrackedPaths = unique
			}
		}
	}

	ev.TrackedDiff, ev.HasTrackedDiff = captureRecoveryOp(ctx, cwd, GitProbeOp{Kind: OpDiffBinary}, limits, CaptureItemTrackedDiff, &ev.Omissions)
	ev.IndexDiff, ev.HasIndexDiff = captureRecoveryOp(ctx, cwd, GitProbeOp{Kind: OpDiffCachedBinary}, limits, CaptureItemIndexDiff, &ev.Omissions)
	ev.IndexEntries, ev.HasIndexEntry = captureRecoveryOp(ctx, cwd, GitProbeOp{Kind: OpLsFilesStage}, limits, CaptureItemIndexEntries, &ev.Omissions)

	if hasStatus && ev.HasTrackedDiff && ev.HasIndexDiff && ev.HasIndexEntry && hasUntracked {
		val := canonical.Map(
			canonical.Entry("status", canonical.Bytes(status)),
			canonical.Entry("tracked_diff", canonical.Bytes(ev.TrackedDiff)),
			canonical.Entry("index_diff", canonical.Bytes(ev.IndexDiff)),
			canonical.Entry("index_entries", canonical.Bytes(ev.IndexEntries)),
			canonical.Entry("untracked_scope", canonical.String(string(scope))),
			canonical.Entry("untracked_manifest", canonical.Bytes(untrackedManifest)),
		)
		if digest, err := canonical.SHA256("recovery_fence_fingerprint_v2", 2, val); err == nil {
			ev.Fingerprint = hex.EncodeToString(digest[:])
		}
	}
	return ev, nil
}

func captureRecoveryOp(
	ctx context.Context,
	cwd string,
	op GitProbeOp,
	limits ProbeLimits,
	item RecoveryGitCaptureItem,
	omissions *[]RecoveryGitCaptureOmission,
) ([]byte, bool) {
	out, perr := runOp(ctx, cwd, op, limits)
	if perr != nil {
		*omissions = append(*omissions, RecoveryGitCaptureOmission{Item: item, Reason: perr.Reason})
		return nil, false
	}
	if out.hasCode && out.code == 0 && !out.truncated && !out.timedOut {
		return out.stdout, true
	}
	reason := ReasonCorruptAdminMetadata
	if out.timedOut {
		reason = ReasonTimeout
	} else if out.truncated {
		reason = ReasonOutputLimitExceeded
	}
	*omissions = append(*omissions, RecoveryGitCaptureOmission{Item: item, Reason: reason})
	return nil, false
}

// ProbeAffectedPathGitProofPinned collects path-local HEAD blob, stage-0 index,
// and admin directory identity proof for supervised patch verification.
func ProbeAffectedPathGitProofPinned(
	ctx context.Context,
	pinned *PinnedDir,
	relativePath string,
	limits ProbeLimits,
) (*AffectedPathGitProof, error) {
	if err := limits.Validate(); err != nil {
		return nil, err
	}
	if err := pinned.Validate(); err != nil {
		return nil, ErrInvalidInput
	}
	validPath, err := ParseValidatedRelativeGitPath(relativePath)
	if err != nil {
		return nil, err
	}
	runCtx, cancel := effectiveContext(ctx, limits.MaxDuration)
	defer cancel()

	cwd := pinned.ProcPath()
	adminOut, ok := requiredProbeOutput(runCtx, cwd, GitProbeOp{Kind: OpRevParseAdminDirs}, limits)
	if !ok || !utf8.Valid(adminOut) {
		return nil, nil
	}
	adminLines := splitLines(string(adminOut))
	if len(adminLines) < 2 {
		return nil, nil
	}
	indexOut, ok := requiredProbeOutput(runCtx, cwd, GitProbeOp{Kind: OpLsFilesStagePath, Path: validPath}, limits)
	if !ok {
		return nil, nil
	}
	treeOut, ok := requiredProbeOutput(runCtx, cwd, GitProbeOp{Kind: OpLsTreeHeadPath, Path: validPath}, limits)
	if !ok {
		return nil, nil
	}
	pathBytes := []byte(validPath.String())
	indexEntry, ok := parseExactIndexEntry(indexOut, pathBytes, limits.MaxRecords)
	if !ok {
		return nil, nil
	}
	headEntry, ok := parseExactTreeEntry(treeOut, pathBytes, limits.MaxRecords)
	if !ok {
		return nil, nil
	}
	gitDirPath := pinnedAbsolutize(cwd, cwd, adminLines[0])
	commonDirPath := pinnedAbsolutize(cwd, cwd, adminLines[1])
	gitDirID, ok := readAdminIdentity(gitDirPath)
	if !ok {
		return nil, nil
	}
	commonDirID, ok := readAdminIdentity(commonDirPath)
	if !ok {
		return nil, nil
	}
	return &AffectedPathGitProof{
		HeadEntry:         headEntry,
		IndexEntry:        indexEntry,
		GitDir:            gitDirPath,
		GitDirIdentity:    gitDirID,
		CommonDir:         commonDirPath,
		CommonDirIdentity: commonDirID,
	}, nil
}

func requiredProbeOutput(ctx context.Context, cwd string, op GitProbeOp, limits ProbeLimits) ([]byte, bool) {
	out, perr := runOp(ctx, cwd, op, limits)
	if perr != nil || !out.hasCode || out.code != 0 || out.truncated || out.timedOut {
		return nil, false
	}
	return out.stdout, true
}

func exactNulRecordMetadata(output, pathBytes []byte, maxRecords int) (string, bool) {
	var records [][]byte
	for _, rec := range bytes.Split(output, []byte{0}) {
		if len(rec) > 0 {
			records = append(records, rec)
		}
	}
	if len(records) > maxRecords {
		return "", false
	}
	var match []byte
	matchCount := 0
	for _, rec := range records {
		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			continue
		}
		if bytes.Equal(rec[tab+1:], pathBytes) {
			match = rec[:tab]
			matchCount++
		}
	}
	if matchCount != 1 || !utf8.Valid(match) {
		return "", false
	}
	return string(match), true
}

func validOctalMode(mode string) bool {
	if len(mode) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if mode[i] < '0' || mode[i] > '7' {
			return false
		}
	}
	return true
}

func parseExactIndexEntry(output, pathBytes []byte, maxRecords int) (GitIndexEntryProof, bool) {
	meta, ok := exactNulRecordMetadata(output, pathBytes, maxRecords)
	if !ok {
		return GitIndexEntryProof{}, false
	}
	fields := strings.Split(meta, " ")
	if len(fields) != 3 || !validOctalMode(fields[0]) {
		return GitIndexEntryProof{}, false
	}
	oid, err := ParseGitOid(fields[1])
	if err != nil {
		return GitIndexEntryProof{}, false
	}
	stage, err := strconv.ParseUint(fields[2], 10, 8)
	if err != nil || stage != 0 {
		return GitIndexEntryProof{}, false
	}
	return GitIndexEntryProof{
		Mode:  fields[0],
		Oid:   oid,
		Stage: uint8(stage),
	}, true
}

func parseExactTreeEntry(output, pathBytes []byte, maxRecords int) (GitTreeEntryProof, bool) {
	meta, ok := exactNulRecordMetadata(output, pathBytes, maxRecords)
	if !ok {
		return GitTreeEntryProof{}, false
	}
	fields := strings.Split(meta, " ")
	if len(fields) != 3 || !validOctalMode(fields[0]) || fields[1] != "blob" {
		return GitTreeEntryProof{}, false
	}
	oid, err := ParseGitOid(fields[2])
	if err != nil {
		return GitTreeEntryProof{}, false
	}
	return GitTreeEntryProof{
		Mode:       fields[0],
		ObjectKind: fields[1],
		Oid:        oid,
	}, true
}

func readAdminIdentity(path string) (GitAdminIdentity, bool) {
	var st unix.Stat_t
	var err error
	for {
		err = unix.Lstat(path, &st)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return GitAdminIdentity{}, false
	}
	return GitAdminIdentity{
		Filesystem: FilesystemIdentity{Device: st.Dev, Inode: st.Ino},
		Owner:      st.Uid,
		Mode:       st.Mode,
	}, true
}

func pinnedAbsolutize(cwd, logicalRoot, value string) string {
	if filepath.IsAbs(value) {
		return filepath.Clean(value)
	}
	base := cwd
	if logicalRoot != "" {
		base = logicalRoot
	}
	return filepath.Join(base, value)
}

func splitLines(text string) []string {
	text = strings.TrimSuffix(text, "\n")
	if text == "" {
		return nil
	}
	lines := strings.Split(text, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

// DefaultGitProbe implements the GitProbe interface using hermetic read-only operations.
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

func (DefaultGitProbe) ProbeWorktree(ctx context.Context, loc WorkspaceGitLocation, lim ProbeLimits) (WorktreeProbeResult, error) {
	return ProbeRepository(
		ctx,
		loc.WorktreePath,
		HostTrustTrusted,
		[]string{"git_probe:worktree"},
		time.Now().UnixMicro(),
		lim,
		nil,
		nil,
	)
}

func (DefaultGitProbe) IsAncestor(ctx context.Context, commonDir string, ancestor, descendant GitOid) (AncestorStatus, error) {
	return ProbeIsAncestor(ctx, commonDir, ancestor, descendant, DefaultProbeLimits())
}

func (DefaultGitProbe) RemoteFingerprint(rawURL string) (string, error) {
	return RemoteFingerprint(rawURL)
}
