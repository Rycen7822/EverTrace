package pi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"evertrace/internal/adapter"
	"evertrace/internal/hostwire/semver"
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
	return adapter.ResolveHomeDirFromEnv(home, envAgentDir, filepath.Join(".pi", "agent"), true)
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
	normalized, ok := adapter.NormalizeLexicalAllowDot(executable)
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

// ValidateHostExecutable delegates to adapter.ValidateHostExecutable.
func ValidateHostExecutable(path string) (string, error) {
	return adapter.ValidateHostExecutable(path)
}

// ValidatePackageBinary delegates to adapter.ValidatePackageBinary.
func ValidatePackageBinary(path string) error {
	_, err := adapter.ValidatePackageBinary(path)
	return err
}

// ValidateOptionalUserDir delegates to adapter.ValidateOptionalUserDir.
func ValidateOptionalUserDir(dir string) error {
	return adapter.ValidateOptionalUserDir(dir)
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
	return adapter.RunBoundedProbeCommand(ctx, exe, args, adapter.ProbeCommandOpts{
		Timeout:        defaultProbeTimeout,
		MaxBytes:       maxProbeOutputBytes,
		ExtraEnv:       extraEnv,
		FailOnOverflow: true,
	})
}
