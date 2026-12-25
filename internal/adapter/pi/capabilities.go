package pi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"evertrace/internal/adapter"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/semver"

	"golang.org/x/sys/unix"
)

const (
	defaultProbeTimeout = 3 * time.Second
	maxProbeOutputBytes = 16 * 1024
	shebangHeaderBytes  = 256
)

// ValidVersion reports whether value is a strict SemVer 2.0.0 string matching
// Pi's `--version` contract (<= 64 bytes, no leading zeros, no control chars).
func ValidVersion(value string) bool {
	return semver.IsValid(value)
}

// DefaultAgentDir resolves Pi's agent directory from home and an optional
// PI_CODING_AGENT_DIR override (expanding `~` / `~/...`, rejecting relative
// paths, `..`, and control characters; defaulting to `<home>/.pi/agent`).
func DefaultAgentDir(home, envAgentDir string) (string, error) {
	normHome, ok := normalizeLexicalAllowDot(home)
	if !ok {
		return "", adapter.ErrInstallInvalidType
	}
	var resolved string
	if envAgentDir != "" {
		if hasControlChars(envAgentDir) {
			return "", adapter.ErrInstallInvalidType
		}
		switch {
		case envAgentDir == "~":
			resolved = normHome
		case strings.HasPrefix(envAgentDir, "~/"):
			rest := strings.TrimLeft(envAgentDir[2:], "/")
			if rest == "" {
				resolved = normHome
			} else {
				resolved = normHome + "/" + rest
			}
		default:
			resolved = envAgentDir
		}
	} else {
		resolved = filepath.Join(normHome, ".pi", "agent")
	}
	normalized, ok := normalizeLexicalAllowDot(resolved)
	if !ok {
		return "", adapter.ErrInstallInvalidType
	}
	return normalized, nil
}

// IsExecutableBasename reports whether name is a recognized Pi executable
// basename (`pi`, `pi-*`, `pi_*`, `pi.*`).
func IsExecutableBasename(name string) bool {
	return name == "pi" ||
		strings.HasPrefix(name, "pi-") ||
		strings.HasPrefix(name, "pi_") ||
		strings.HasPrefix(name, "pi.")
}

// NormalizeExecutablePath validates a Pi executable path, allowing interior
// `/./` segments (matching Rust `normalize_pi_executable_path`) while rejecting
// relative paths, `..`, trailing `/.`, control chars, and paths > 4096 bytes.
func NormalizeExecutablePath(executable string) (string, error) {
	if strings.HasSuffix(executable, "/.") {
		return "", adapter.ErrInstallInvalidType
	}
	normalized, ok := normalizeLexicalAllowDot(executable)
	if !ok || normalized == "/" {
		return "", adapter.ErrInstallInvalidType
	}
	return normalized, nil
}

// JSRuntimeName normalizes supported JS shebang runtime names.
func JSRuntimeName(name string) (string, bool) {
	switch name {
	case "node", "nodejs", "bun":
		return name, true
	default:
		return "", false
	}
}

// ParseShebangTarget parses a `#!` shebang header and returns
// `(viaEnv, targetBasename, ok)`. Supports `#!/usr/bin/env [-S] <runtime>`.
func ParseShebangTarget(head []byte) (bool, string, bool) {
	firstLine := head
	if nl := bytes.IndexByte(head, '\n'); nl >= 0 {
		firstLine = head[:nl]
	}
	if !utf8.Valid(firstLine) {
		return false, "", false
	}
	text := strings.TrimSuffix(string(firstLine), "\r")
	rest, ok := strings.CutPrefix(text, "#!")
	if !ok {
		return false, "", false
	}
	tokens := strings.Fields(rest)
	if len(tokens) == 0 {
		return false, "", false
	}
	interp := filepath.Base(tokens[0])
	if interp == "" || interp == "." || interp == "/" {
		return false, "", false
	}
	if interp != "env" {
		return false, interp, true
	}
	for i := 1; i < len(tokens); i++ {
		if tokens[i] == "-S" {
			continue
		}
		target := filepath.Base(tokens[i])
		if target == "" || target == "." || target == "/" {
			return false, "", false
		}
		return true, target, true
	}
	return false, "", false
}

// ResolveVerifiedShebangRuntime inspects canonical for a
// `#!/usr/bin/env [-S] node|nodejs|bun` shebang and searches verified sibling
// JS runtimes next to executable, canonical, and any `node_modules` ancestor's
// `../bin/<runtime>` or `../../bin/<runtime>` without relying on PATH.
func ResolveVerifiedShebangRuntime(executable, canonical string) (string, bool) {
	runtimeName, ok := envJSRuntimeFromScript(canonical)
	if !ok {
		return "", false
	}
	var candidates []string
	if dir := filepath.Dir(executable); dir != "" && dir != "." {
		candidates = append(candidates, filepath.Join(dir, runtimeName))
	}
	if dir := filepath.Dir(canonical); dir != "" && dir != "." {
		candidates = append(candidates, filepath.Join(dir, runtimeName))
	}
	for cur := canonical; ; {
		if filepath.Base(cur) == "node_modules" {
			parent := filepath.Dir(cur)
			if parent != cur {
				candidates = append(candidates, filepath.Join(parent, "bin", runtimeName))
				prefix := filepath.Dir(parent)
				if prefix != parent {
					candidates = append(candidates, filepath.Join(prefix, "bin", runtimeName))
				}
			}
		}
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
	for _, candidate := range candidates {
		if resolved, err := ValidateHostExecutable(candidate); err == nil {
			return resolved, true
		}
	}
	return "", false
}

// ProbeHost validates exe and optional configDir, resolves any sibling
// `#!/usr/bin/env node|nodejs|bun` JS runtime without PATH, executes
// `--version` with `PI_CODING_AGENT_DIR=<configDir>` under a bounded 3s / 16 KiB
// budget, and verifies strict SemVer output.
func (*Adapter) ProbeHost(ctx context.Context, exe, configDir string) (adapter.HostProbe, error) {
	normalized, err := NormalizeExecutablePath(exe)
	if err != nil {
		return adapter.HostProbe{}, err
	}
	canonical, err := ValidateHostExecutable(normalized)
	if err != nil {
		return adapter.HostProbe{}, err
	}
	if !validPiExecutableName(normalized, canonical) {
		return adapter.HostProbe{}, adapter.ErrInstallInvalidType
	}
	if configDir != "" {
		if err := ValidateOptionalUserDir(configDir); err != nil {
			return adapter.HostProbe{}, err
		}
	}

	probeCtx, cancel := withBoundedProbeTimeout(ctx)
	defer cancel()

	var env []string
	if configDir != "" {
		env = []string{"PI_CODING_AGENT_DIR=" + configDir}
	}

	var (
		status      int
		stdout      string
		runtimePath string
	)
	if runtime, ok := ResolveVerifiedShebangRuntime(normalized, canonical); ok {
		runtimePath = runtime
		status, stdout, err = runBoundedCommand(probeCtx, runtime, []string{canonical, "--version"}, env)
	} else {
		status, stdout, err = runBoundedCommand(probeCtx, normalized, []string{"--version"}, env)
	}
	if err != nil {
		return adapter.HostProbe{}, err
	}
	version := strings.TrimSpace(stdout)
	if status != 0 || !ValidVersion(version) {
		return adapter.HostProbe{}, adapter.ErrInstallInvalidType
	}
	caps := map[string]string{
		"version": version,
	}
	if runtimePath != "" {
		caps["js_runtime"] = runtimePath
	}
	return adapter.HostProbe{
		HostKind:       adapter.HostPi,
		ExecutablePath: normalized,
		Version:        version,
		ConfigDir:      configDir,
		HooksSupported: true,
		HooksEnabled:   true,
		Capabilities:   caps,
	}, nil
}

// InventoryProfileVersion runs `<pinnedExecutable> --version` under ctx and
// verifies strict SemVer output.
func InventoryProfileVersion(ctx context.Context, pinnedExecutable string) bool {
	probeCtx, cancel := withBoundedProbeTimeout(ctx)
	defer cancel()
	status, out, err := runBoundedCommand(probeCtx, pinnedExecutable, []string{"--version"}, nil)
	return err == nil && status == 0 && ValidVersion(strings.TrimSpace(out))
}

// InventoryProfileVersionWithRuntime runs `<runtime> <script> --version` under
// ctx and verifies strict SemVer output.
func InventoryProfileVersionWithRuntime(ctx context.Context, runtimePath, scriptPath string) bool {
	probeCtx, cancel := withBoundedProbeTimeout(ctx)
	defer cancel()
	status, out, err := runBoundedCommand(probeCtx, runtimePath, []string{scriptPath, "--version"}, nil)
	return err == nil && status == 0 && ValidVersion(strings.TrimSpace(out))
}

// ValidateHostExecutable verifies path (allowing a final symlink owned by root
// or euid pointing to a verified regular executable) and returns its canonical
// executable path.
func ValidateHostExecutable(path string) (string, error) {
	normalized, ok := hwcodex.NormalizeLexicalAbsolute(path)
	if !ok || normalized == "/" {
		return "", adapter.ErrInstallInvalidType
	}
	parent := filepath.Dir(normalized)
	if err := verifyRealDirAncestors(parent); err != nil {
		return "", err
	}
	uid := uint32(os.Geteuid())
	var parentSt unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, parent, &parentSt, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return "", adapter.ErrInstallIO
	}
	if (parentSt.Uid != 0 && parentSt.Uid != uid) || parentSt.Mode&0o022 != 0 {
		return "", adapter.ErrInstallInvalidPermissions
	}
	var st unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, normalized, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return "", adapter.ErrInstallIO
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		if st.Uid != 0 && st.Uid != uid {
			return "", adapter.ErrInstallInvalidPermissions
		}
		canonical, err := filepath.EvalSymlinks(normalized)
		if err != nil {
			return "", adapter.ErrInstallIO
		}
		if err := ValidatePackageBinary(canonical); err != nil {
			return "", err
		}
		return canonical, nil
	}
	if err := ValidatePackageBinary(normalized); err != nil {
		return "", err
	}
	return normalized, nil
}

// ValidatePackageBinary verifies that path is a regular executable non-symlink
// file owned by root or euid with mode&0o022 == 0 and mode&0o111 != 0 beneath
// safe non-symlink ancestors.
func ValidatePackageBinary(path string) error {
	normalized, ok := hwcodex.NormalizeLexicalAbsolute(path)
	if !ok || normalized == "/" {
		return adapter.ErrInstallInvalidType
	}
	parent := filepath.Dir(normalized)
	if err := verifyRealDirAncestors(parent); err != nil {
		return err
	}
	uid := uint32(os.Geteuid())
	var st unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, normalized, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return adapter.ErrInstallIO
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG ||
		(st.Uid != 0 && st.Uid != uid) ||
		st.Mode&0o022 != 0 ||
		st.Mode&0o111 == 0 {
		return adapter.ErrInstallInvalidType
	}
	var parentSt unix.Stat_t
	if err := unix.Stat(parent, &parentSt); err != nil {
		return adapter.ErrInstallIO
	}
	if (parentSt.Uid != 0 && parentSt.Uid != uid) || parentSt.Mode&0o022 != 0 {
		return adapter.ErrInstallInvalidPermissions
	}
	return nil
}

// ValidateOptionalUserDir checks that dir is a strict lexical absolute path
// whose existing ancestors are real non-symlink directories, and if dir itself
// exists it is owned by euid with mode&0o022 == 0.
func ValidateOptionalUserDir(dir string) error {
	normalized, ok := hwcodex.NormalizeLexicalAbsolute(dir)
	if !ok {
		return adapter.ErrInstallInvalidType
	}
	uid := uint32(os.Geteuid())
	cur := normalized
	for {
		var st unix.Stat_t
		err := unix.Fstatat(unix.AT_FDCWD, cur, &st, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return adapter.ErrInstallInvalidType
			}
			if cur == normalized && (st.Uid != uid || st.Mode&0o022 != 0) {
				return adapter.ErrInstallInvalidPermissions
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return adapter.ErrInstallIO
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

func verifyRealDirAncestors(dir string) error {
	cur := dir
	for {
		var st unix.Stat_t
		if err := unix.Fstatat(unix.AT_FDCWD, cur, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return adapter.ErrInstallIO
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return adapter.ErrInstallInvalidType
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
}

func envJSRuntimeFromScript(path string) (string, bool) {
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()
	var buf [shebangHeaderBytes]byte
	n, err := io.ReadFull(f, buf[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", false
	}
	viaEnv, target, ok := ParseShebangTarget(buf[:n])
	if !ok || !viaEnv {
		return "", false
	}
	return JSRuntimeName(target)
}

func validPiExecutableName(requested, canonical string) bool {
	isCodex := func(p string) bool {
		base := filepath.Base(p)
		return base == "codex" || strings.HasPrefix(base, "codex-")
	}
	isPi := func(p string) bool {
		return IsExecutableBasename(filepath.Base(p))
	}
	return !isCodex(requested) && !isCodex(canonical) && (isPi(requested) || isPi(canonical))
}

func withBoundedProbeTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) <= defaultProbeTimeout {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, defaultProbeTimeout)
}

func runBoundedCommand(ctx context.Context, exe string, args []string, extraEnv []string) (int, string, error) {
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Stdin = nil
	cmd.Stderr = io.Discard
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, "", adapter.ErrInstallIO
	}
	if err := cmd.Start(); err != nil {
		return 0, "", adapter.ErrInstallIO
	}
	out, readErr := io.ReadAll(io.LimitReader(stdout, maxProbeOutputBytes+1))
	waitErr := cmd.Wait()
	if ctx.Err() != nil {
		return 0, "", adapter.ErrInstallResourceExhausted
	}
	if readErr != nil {
		return 0, "", adapter.ErrInstallIO
	}
	if len(out) > maxProbeOutputBytes {
		return 0, "", adapter.ErrInstallResourceExhausted
	}
	status := 0
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			status = exitErr.ExitCode()
		} else {
			return 0, "", adapter.ErrInstallIO
		}
	}
	return status, string(out), nil
}

// normalizeLexicalAllowDot accepts absolute paths up to 4096 bytes with no
// control chars and no `..` segments, collapsing redundant `/` and `.` segments.
func normalizeLexicalAllowDot(raw string) (string, bool) {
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
