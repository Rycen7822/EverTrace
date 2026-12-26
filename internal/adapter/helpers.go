package adapter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/hostwire"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/security"

	"golang.org/x/sys/unix"
)

const (
	defaultProbeCmdTimeout = 3 * time.Second
	defaultProbeMaxBytes   = 16 * 1024
)

// ValidatePackageBinary verifies that path is a non-symlink regular executable
// file owned by root or euid, non-group/world-writable, with executable bits
// set and safe non-symlink ancestor directories (parent owned by root or euid
// and non-group/world-writable).
func ValidatePackageBinary(path string) (unix.Stat_t, error) {
	uid, st, err := validateExecAncestors(path)
	if err != nil {
		return unix.Stat_t{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG ||
		(st.Uid != 0 && st.Uid != uid) ||
		st.Mode&0o022 != 0 ||
		st.Mode&0o111 == 0 {
		return unix.Stat_t{}, ErrInstallInvalidType
	}
	return st, nil
}

// ValidateHostExecutable validates a host CLI binary (permitting a root/user-
// owned final symlink whose canonical target satisfies ValidatePackageBinary)
// and returns the canonical executable path.
func ValidateHostExecutable(path string) (string, error) {
	uid, st, err := validateExecAncestors(path)
	if err != nil {
		return "", err
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		if st.Uid != 0 && st.Uid != uid {
			return "", ErrInstallInvalidPermissions
		}
		canonical, err := filepath.EvalSymlinks(path)
		if err != nil {
			return "", ErrInstallIO
		}
		if _, err := ValidatePackageBinary(canonical); err != nil {
			return "", err
		}
		return canonical, nil
	}
	if _, err := ValidatePackageBinary(path); err != nil {
		return "", err
	}
	return path, nil
}

func validateExecAncestors(path string) (uint32, unix.Stat_t, error) {
	parts, err := security.ValidateLexicalAbsolutePath(path)
	if err != nil || len(parts) == 0 {
		return 0, unix.Stat_t{}, ErrInstallInvalidType
	}
	uid := uint32(os.Geteuid())
	cur := "/"
	for _, comp := range parts[:len(parts)-1] {
		cur = filepath.Join(cur, comp)
		var st unix.Stat_t
		if err := security.FstatatNoEINTR(unix.AT_FDCWD, cur, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return 0, unix.Stat_t{}, ErrInstallIO
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return 0, unix.Stat_t{}, ErrInstallInvalidType
		}
	}
	var parentSt unix.Stat_t
	if err := security.FstatatNoEINTR(unix.AT_FDCWD, filepath.Dir(path), &parentSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return 0, unix.Stat_t{}, ErrInstallIO
	}
	if (parentSt.Uid != 0 && parentSt.Uid != uid) || parentSt.Mode&0o022 != 0 {
		return 0, unix.Stat_t{}, ErrInstallInvalidPermissions
	}
	var st unix.Stat_t
	if err := security.FstatatNoEINTR(unix.AT_FDCWD, path, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return 0, unix.Stat_t{}, ErrInstallIO
	}
	return uid, st, nil
}

// ValidateOptionalUserDir checks that dir is a lexical absolute path whose
// existing ancestors are real non-symlink directories, and if dir itself exists
// it is owned by euid with mode&0o022 == 0.
func ValidateOptionalUserDir(dir string) error {
	normalized, ok := hwcodex.NormalizeLexicalAbsolute(dir)
	if !ok {
		return ErrInstallInvalidType
	}
	uid := uint32(os.Geteuid())
	cur := normalized
	for {
		var st unix.Stat_t
		err := security.FstatatNoEINTR(unix.AT_FDCWD, cur, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return ErrInstallInvalidType
			}
			if cur == normalized && (st.Uid != uid || st.Mode&0o022 != 0) {
				return ErrInstallInvalidPermissions
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return ErrInstallIO
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

// ProbeCommandOpts configures RunBoundedProbeCommand.
type ProbeCommandOpts struct {
	Timeout        time.Duration // defaults to 3s when <= 0
	MaxBytes       int           // defaults to 16 KiB when <= 0
	ExtraEnv       []string
	CombineStderr  bool  // redirect stderr into the bounded output buffer (e.g. AGY --help)
	FailOnOverflow bool  // kill child and return ErrInstallResourceExhausted when output > MaxBytes
	RequireUTF8    bool  // return ErrInstallInvalidType if output is not valid UTF-8
	TimeoutErr     error // error returned on context timeout/cancel (defaults to ErrInstallResourceExhausted)
}

type boundedDrainWriter struct {
	buf   bytes.Buffer
	limit int
}

func (w *boundedDrainWriter) Write(p []byte) (int, error) {
	rem := w.limit - w.buf.Len()
	if rem > 0 {
		n := min(len(p), rem)
		_, _ = w.buf.Write(p[:n])
	}
	// Drain excess bytes without blocking the child pipe so Wait completes cleanly.
	return len(p), nil
}

// RunBoundedProbeCommand executes exe with args under a bounded deadline and
// output cap. When opts.FailOnOverflow is true, overflowing children are killed
// immediately; otherwise excess bytes are drained cleanly and truncated output
// is returned (used by AGY --help probes).
func RunBoundedProbeCommand(ctx context.Context, exe string, args []string, opts ProbeCommandOpts) (int, string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultProbeCmdTimeout
	}
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultProbeMaxBytes
	}
	timeoutErr := opts.TimeoutErr
	if timeoutErr == nil {
		timeoutErr = ErrInstallResourceExhausted
	}

	runCtx := ctx
	var cancel context.CancelFunc
	if deadline, has := ctx.Deadline(); !has || time.Until(deadline) > timeout {
		runCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	cmd := exec.CommandContext(runCtx, exe, args...)
	cmd.Stdin = nil
	if len(opts.ExtraEnv) > 0 {
		cmd.Env = append(os.Environ(), opts.ExtraEnv...)
	}

	var (
		outBytes []byte
		waitErr  error
	)
	if !opts.FailOnOverflow {
		out := &boundedDrainWriter{limit: maxBytes}
		cmd.Stdout = out
		if opts.CombineStderr {
			cmd.Stderr = out
		} else {
			cmd.Stderr = io.Discard
		}
		waitErr = cmd.Run()
		if runCtx.Err() != nil {
			return -1, "", timeoutErr
		}
		outBytes = out.buf.Bytes()
	} else {
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return -1, "", ErrInstallIO
		}
		if opts.CombineStderr {
			cmd.Stderr = cmd.Stdout
		} else {
			cmd.Stderr = io.Discard
		}
		if err := cmd.Start(); err != nil {
			return -1, "", ErrInstallIO
		}
		var buf bytes.Buffer
		n, readErr := buf.ReadFrom(io.LimitReader(stdout, int64(maxBytes)+1))
		if n > int64(maxBytes) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			return -1, "", ErrInstallResourceExhausted
		}
		waitErr = cmd.Wait()
		if runCtx.Err() != nil {
			return -1, "", timeoutErr
		}
		if readErr != nil {
			return -1, "", ErrInstallIO
		}
		outBytes = buf.Bytes()
	}

	if opts.RequireUTF8 && !utf8.Valid(outBytes) {
		return -1, "", ErrInstallInvalidType
	}
	exitCode := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			return -1, "", ErrInstallIO
		}
	}
	return exitCode, string(outBytes), nil
}

// FormatHookCommand formats the managed hook command string:
// `'<hook_abs>' --runtime-snapshot '<data_root>/runtime/hook-runtime-v1.json'`.
func FormatHookCommand(hookPath, dataRoot string) (string, error) {
	qHook, err := ShellQuotePath(hookPath)
	if err != nil {
		return "", err
	}
	qSnap, err := ShellQuotePath(filepath.Join(dataRoot, hostwire.SnapshotRelPath))
	if err != nil {
		return "", err
	}
	return qHook + " --runtime-snapshot " + qSnap, nil
}

// ParseHookCommand validates a managed hook command against dataRoot and
// returns the normalized absolute hook executable path.
func ParseHookCommand(command, dataRoot string) (string, error) {
	rawSnap := filepath.Join(dataRoot, hostwire.SnapshotRelPath)
	qRawSnap, err := ShellQuotePath(rawSnap)
	if err != nil {
		return "", err
	}
	quoted, ok := strings.CutSuffix(command, " --runtime-snapshot "+qRawSnap)
	if !ok {
		normRoot, okNorm := hwcodex.NormalizeLexicalAbsolute(dataRoot)
		if !okNorm {
			return "", ErrInstallInvalidType
		}
		qNormSnap, err := ShellQuotePath(filepath.Join(normRoot, hostwire.SnapshotRelPath))
		if err != nil {
			return "", err
		}
		quoted, ok = strings.CutSuffix(command, " --runtime-snapshot "+qNormSnap)
		if !ok {
			return "", ErrInstallInvalidType
		}
	}
	if len(quoted) < 2 || quoted[0] != '\'' || quoted[len(quoted)-1] != '\'' {
		return "", ErrInstallInvalidType
	}
	rawHook := strings.ReplaceAll(quoted[1:len(quoted)-1], `'\''`, "'")
	normHook, ok := hwcodex.NormalizeLexicalAbsolute(rawHook)
	if !ok {
		return "", ErrInstallInvalidType
	}
	reQuoted, err := ShellQuotePath(rawHook)
	if err != nil || reQuoted != quoted {
		return "", ErrInstallInvalidType
	}
	return normHook, nil
}

// FormatMCPLocatorArgs builds the canonical EverTrace MCP argv slice.
func FormatMCPLocatorArgs(configPath, hostExecutable, hostConfig string) ([]string, error) {
	if !hwcodex.ValidLexicalAbsolutePath(configPath) {
		return nil, ErrInstallInvalidType
	}
	args := []string{"--config", configPath, "--mcp"}
	if hostExecutable != "" || hostConfig != "" {
		if !hwcodex.ValidLexicalAbsolutePath(hostExecutable) || !hwcodex.ValidLexicalAbsolutePath(hostConfig) {
			return nil, ErrInstallInvalidType
		}
		args = append(args, "--host-executable", hostExecutable, "--host-config", hostConfig)
	}
	return args, nil
}

// ParseMCPLocatorArgs validates EverTrace's MCP argv slice and optional
// expected config/host-config paths. When allowInteriorDot is true (Pi),
// legacy interior `/./` segments are accepted.
func ParseMCPLocatorArgs(
	args []string,
	expectedConfig, expectedHostConfig string,
	allowInteriorDot bool,
) (cfgPath, hostExe, hostCfg string, hasHost bool, err error) {
	validPath := func(p string) bool {
		if allowInteriorDot {
			_, ok := NormalizeLexicalAllowDot(p)
			return ok
		}
		return hwcodex.ValidLexicalAbsolutePath(p)
	}
	switch len(args) {
	case 3:
		if args[0] != "--config" || args[2] != "--mcp" || !validPath(args[1]) {
			return "", "", "", false, ErrInstallInvalidType
		}
		if expectedConfig != "" && args[1] != expectedConfig {
			return "", "", "", false, ErrInstallInvalidType
		}
		return args[1], "", "", false, nil
	case 7:
		if args[0] != "--config" || args[2] != "--mcp" ||
			args[3] != "--host-executable" || args[5] != "--host-config" ||
			!validPath(args[1]) || !validPath(args[4]) || !validPath(args[6]) {
			return "", "", "", false, ErrInstallInvalidType
		}
		if (expectedConfig != "" && args[1] != expectedConfig) ||
			(expectedHostConfig != "" && args[6] != expectedHostConfig) {
			return "", "", "", false, ErrInstallInvalidType
		}
		return args[1], args[4], args[6], true, nil
	default:
		return "", "", "", false, ErrInstallInvalidType
	}
}

// ApplyInstallPlan executes a planned host installation or uninstallation
// transactionally via Tx and InstallFile with automatic reverse-order rollback
// on any publication or postPublish failure.
func ApplyInstallPlan(plan *InstallPlan, postPublish func() error) (*TxResult, error) {
	if plan == nil {
		return nil, ErrInstallInvalidType
	}
	tx := NewTx()
	defer tx.Close()

	for _, pf := range plan.Files {
		if !pf.Delete {
			if err := EnsureInstallParent(filepath.Dir(pf.Path)); err != nil {
				return nil, err
			}
			f, err := tx.Stage(pf.Path, pf.Content)
			if err != nil {
				return nil, err
			}
			mode := pf.Mode
			if mode == 0 {
				mode = 0o600
			}
			f.SetMode(mode)
		} else {
			if _, err := tx.StageDelete(pf.Path); err != nil {
				return nil, err
			}
		}
	}
	return tx.Commit(postPublish)
}

// SessionSourceFingerprint computes the deterministic SHA-256 fingerprint over
// full kernel stat identity `(dev:ino:size:mtimeSec:mtimeNsec:ctimeSec:ctimeNsec)`.
func SessionSourceFingerprint(id security.FileIdentity) string {
	raw := fmt.Sprintf("%d:%d:%d:%d:%d:%d:%d",
		id.Dev, id.Ino, id.Size,
		id.MtimeSec, id.MtimeNsec,
		id.CtimeSec, id.CtimeNsec,
	)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// SessionSourceRevision computes the deterministic SHA-256 revision key over
// `(dev:ino)`.
func SessionSourceRevision(id security.FileIdentity) string {
	raw := fmt.Sprintf("%d:%d", id.Dev, id.Ino)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ValidCalendarDateTime validates Gregorian calendar date and 24-hour clock
// bounds (including leap years) for session filename timestamps.
func ValidCalendarDateTime(year, month, day, hour, minute, second int) bool {
	var days int
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		days = 31
	case 4, 6, 9, 11:
		days = 30
	case 2:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			days = 29
		} else {
			days = 28
		}
	default:
		return false
	}
	return day >= 1 && day <= days && hour >= 0 && hour < 24 && minute >= 0 && minute < 60 && second >= 0 && second < 60
}

// MarshalPrettyJSON encodes v as HTML-unescaped 2-space-indented JSON bounded
// by MaxInstallFileBytes.
func MarshalPrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, ErrInstallInvalidType
	}
	out := buf.Bytes()
	if int64(len(out)) > MaxInstallFileBytes {
		return nil, ErrInstallResourceExhausted
	}
	return out, nil
}

// NormalizeLexicalAllowDot accepts absolute paths up to 4096 bytes with no
// control chars and no `..` segments, collapsing redundant `/` and `.` segments.
func NormalizeLexicalAllowDot(raw string) (string, bool) {
	if raw == "" || len(raw) > hwcodex.MaxPathBytes || raw[0] != '/' || !utf8.ValidString(raw) {
		return "", false
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	var parts []string
	for _, seg := range strings.Split(raw, "/") {
		switch seg {
		case "", ".":
		case "..":
			return "", false
		default:
			parts = append(parts, seg)
		}
	}
	if len(parts) == 0 {
		return "/", true
	}
	return "/" + strings.Join(parts, "/"), true
}

// ResolveHomeDirFromEnv resolves a host home directory from home and an
// optional envOverride (expanding `~` / `~/...`, defaulting to `<home>/<defaultRel>`).
// When allowDot is true, interior `.` segments are collapsed (Pi); otherwise
// strict lexical absolute paths are required (AGY).
func ResolveHomeDirFromEnv(home, envOverride, defaultRel string, allowDot bool) (string, error) {
	normPath := hwcodex.NormalizeLexicalAbsolute
	if allowDot {
		normPath = NormalizeLexicalAllowDot
	}
	homeNorm := ""
	if home != "" {
		var ok bool
		homeNorm, ok = normPath(home)
		if !ok {
			return "", ErrInstallInvalidType
		}
	}
	var candidate string
	if envOverride != "" {
		for _, r := range envOverride {
			if unicode.IsControl(r) {
				return "", ErrInstallInvalidType
			}
		}
		switch {
		case envOverride == "~":
			if homeNorm == "" {
				return "", ErrInstallInvalidType
			}
			candidate = homeNorm
		case strings.HasPrefix(envOverride, "~/"):
			if homeNorm == "" {
				return "", ErrInstallInvalidType
			}
			rest := strings.TrimLeft(envOverride[2:], "/")
			if rest == "" {
				candidate = homeNorm
			} else {
				candidate = homeNorm + "/" + rest
			}
		default:
			candidate = envOverride
		}
	} else {
		if homeNorm == "" {
			return "", ErrInstallInvalidType
		}
		candidate = filepath.Join(homeNorm, defaultRel)
	}
	resolved, ok := normPath(candidate)
	if !ok {
		return "", ErrInstallInvalidType
	}
	return resolved, nil
}

// HostHomeRoots holds resolved per-host configuration directories derived from
// environment variables, keeping per-host validation errors isolated (e.g.
// invalid EVERTRACE_AGY_HOME populates GeminiConfigErr without failing Codex/Pi).
type HostHomeRoots struct {
	HomeDir         string
	CodexHome       string
	CodexHomeErr    error
	PiAgentDir      string
	PiAgentDirErr   error
	GeminiRootDir   string
	GeminiConfigDir string
	GeminiConfigErr error
}

// ResolveHostHomes resolves absolute Codex, Pi, and Antigravity home roots
// from lookupEnv (`HOME`, `CODEX_HOME`, `PI_CODING_AGENT_DIR`, `EVERTRACE_AGY_HOME`).
func ResolveHostHomes(lookupEnv func(string) (string, bool)) HostHomeRoots {
	if lookupEnv == nil {
		lookupEnv = os.LookupEnv
	}
	get := func(k string) string {
		v, _ := lookupEnv(k)
		return v
	}

	rawHome := get("HOME")
	var out HostHomeRoots
	if normHome, ok := hwcodex.NormalizeLexicalAbsolute(rawHome); ok {
		out.HomeDir = normHome
	}

	codexEnv := get("CODEX_HOME")
	if codexEnv != "" {
		if norm, ok := hwcodex.NormalizeLexicalAbsolute(codexEnv); ok {
			out.CodexHome = norm
		} else {
			out.CodexHomeErr = ErrInstallInvalidType
		}
	} else if out.HomeDir != "" {
		out.CodexHome = filepath.Join(out.HomeDir, ".codex")
	} else {
		out.CodexHomeErr = ErrInstallInvalidType
	}

	piDir, piErr := ResolveHomeDirFromEnv(rawHome, get("PI_CODING_AGENT_DIR"), filepath.Join(".pi", "agent"), true)
	if piErr == nil {
		out.PiAgentDir = piDir
	} else {
		out.PiAgentDirErr = piErr
	}

	geminiDir, geminiErr := ResolveHomeDirFromEnv(rawHome, get("EVERTRACE_AGY_HOME"), ".gemini", false)
	if geminiErr == nil {
		out.GeminiRootDir = geminiDir
		out.GeminiConfigDir = filepath.Join(geminiDir, "config")
	} else {
		out.GeminiConfigErr = geminiErr
	}
	return out
}

// ParseScalarSkillFrontmatter parses closed scalar-only YAML skill frontmatter
// (`---` ... `---`, required non-empty `description`, `name <= 64` runes) used
// by Codex and Pi skill assets.
func ParseScalarSkillFrontmatter(data []byte, fallbackName string) (name, description string, err error) {
	if !utf8.Valid(data) {
		return "", "", ErrInventoryInvalid
	}
	lines := splitFrontmatterLines(string(data))
	if len(lines) == 0 || strings.TrimSpace(lines[0]) != "---" {
		return "", "", ErrInventoryInvalid
	}
	fields := make(map[string]*string)
	closed := false
	for _, line := range lines[1:] {
		if strings.TrimSpace(line) == "---" {
			closed = true
			break
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if r, _ := utf8.DecodeRuneInString(line); unicode.IsSpace(r) {
			return "", "", ErrInventoryUnsupported
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok || !validScalarFrontmatterKey(key) {
			return "", "", ErrInventoryUnsupported
		}
		if val != "" {
			if r, _ := utf8.DecodeRuneInString(val); !unicode.IsSpace(r) {
				return "", "", ErrInventoryUnsupported
			}
		}
		v := strings.TrimSpace(val)
		var scalar *string
		switch {
		case strings.HasPrefix(v, `"`):
			var decoded string
			if err := json.Unmarshal([]byte(v), &decoded); err != nil {
				return "", "", ErrInventoryUnsupported
			}
			scalar = &decoded
		case v == "" || v == "null" || v == "Null" || v == "NULL" || v == "~":
			if key != "name" && key != "description" {
				return "", "", ErrInventoryUnsupported
			}
			scalar = nil
		default:
			if strings.ContainsAny(v, "#[]{}&*!|>'\"%@`") ||
				strings.Contains(v, ": ") ||
				strings.HasPrefix(v, "-") || strings.HasPrefix(v, "?") || strings.HasPrefix(v, ":") ||
				v == "true" || v == "false" || v == "yes" || v == "no" {
				return "", "", ErrInventoryUnsupported
			}
			if _, err := strconv.ParseFloat(v, 64); err == nil {
				return "", "", ErrInventoryUnsupported
			}
			cp := v
			scalar = &cp
		}
		if _, dup := fields[key]; dup {
			if key == "name" || key == "description" {
				return "", "", ErrInventoryInvalid
			}
			return "", "", ErrInventoryUnsupported
		}
		fields[key] = scalar
	}
	if !closed || len(fields) == 0 {
		return "", "", ErrInventoryInvalid
	}
	if _, hasMeta := fields["metadata"]; hasMeta {
		return "", "", ErrInventoryUnsupported
	}
	cleanWS := func(s string) string {
		return strings.Join(strings.Fields(s), " ")
	}
	resolvedName := fallbackName
	if np := fields["name"]; np != nil {
		if c := cleanWS(*np); c != "" {
			resolvedName = c
		}
	}
	dp := fields["description"]
	if dp == nil {
		return "", "", ErrInventoryInvalid
	}
	resolvedDesc := cleanWS(*dp)
	if resolvedName == "" || utf8.RuneCountInString(resolvedName) > 64 || resolvedDesc == "" {
		return "", "", ErrInventoryInvalid
	}
	return resolvedName, resolvedDesc, nil
}

func splitFrontmatterLines(s string) []string {
	raw := strings.Split(s, "\n")
	for i := range raw {
		raw[i] = strings.TrimSuffix(raw[i], "\r")
	}
	return raw
}

func validScalarFrontmatterKey(k string) bool {
	if k == "" {
		return false
	}
	first := k[0]
	if !((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first == '_') {
		return false
	}
	for i := 1; i < len(k); i++ {
		c := k[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
