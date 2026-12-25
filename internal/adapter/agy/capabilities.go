package agy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/semver"
	"evertrace/internal/security"

	"golang.org/x/sys/unix"
)

const (
	defaultProbeTimeout = 3 * time.Second
	maxHelpOutputBytes  = 32 * 1024
	maxVersionOutBytes  = 16 * 1024
	maxManagedVersions  = 256
)

// AgyHostKind identifies whether an AGY host executable is the `agy` CLI or a
// managed `.antigravity-server/bin/<semver>/language_server` binary.
type AgyHostKind string

const (
	HostKindCLI            AgyHostKind = "cli"
	HostKindLanguageServer AgyHostKind = "language_server"
)

// AgyHostProbe captures the verified AGY host kind and SemVer version.
type AgyHostProbe struct {
	HostKind        AgyHostKind
	ObservedVersion string
}

// ValidVersion reports whether value is a strict SemVer 2.0.0 version string
// (delegating to internal/hostwire/semver).
func ValidVersion(value string) bool {
	return semver.IsValid(value)
}

// ProbeHost implements adapter.InstallAdapter by probing either the `agy` CLI
// or a managed `language_server` binary under bounded timeout and output caps.
func (a *Adapter) ProbeHost(ctx context.Context, exe, configDir string) (adapter.HostProbe, error) {
	probe, err := ProbeAgyHost(ctx, exe, configDir)
	if err != nil {
		return adapter.HostProbe{}, err
	}
	return adapter.HostProbe{
		HostKind:       adapter.HostAgy,
		ExecutablePath: exe,
		Version:        probe.ObservedVersion,
		ConfigDir:      configDir,
		HooksSupported: true,
		HooksEnabled:   true,
		Capabilities: map[string]string{
			"agy_host_kind": string(probe.HostKind),
		},
	}, nil
}

// ProbeAgyHost validates exe and configDir ownership/permissions and probes
// either `language_server --help` or `agy --version` + `agy --help`.
func ProbeAgyHost(ctx context.Context, exe, configDir string) (AgyHostProbe, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultProbeTimeout)
		defer cancel()
	}

	canonical, err := validateHostExecutable(exe)
	if err != nil {
		return AgyHostProbe{}, err
	}
	if configDir != "" {
		if err := validateOptionalUserDir(configDir); err != nil {
			return AgyHostProbe{}, err
		}
	}

	if isLanguageServerName(exe) {
		if canonical != exe {
			return AgyHostProbe{}, adapter.ErrInstallInvalidType
		}
		uid := currentUID()
		serverDir, binDir, version, ok := parseManagedLanguageServerPath(exe)
		if !ok {
			return AgyHostProbe{}, adapter.ErrInstallInvalidType
		}
		if err := validateSafeOwnedDir(serverDir, uid); err != nil {
			return AgyHostProbe{}, err
		}
		if err := validateSafeOwnedDir(binDir, uid); err != nil {
			return AgyHostProbe{}, err
		}
		status, help, err := boundedCommand(ctx, exe, []string{"--help"}, maxHelpOutputBytes, true)
		if err != nil {
			return AgyHostProbe{}, err
		}
		if (status != 0 && status != 2) || !hasLanguageServerHelpMarker(help) {
			return AgyHostProbe{}, adapter.ErrInstallInvalidType
		}
		return AgyHostProbe{
			HostKind:        HostKindLanguageServer,
			ObservedVersion: version,
		}, nil
	}

	if !validAgyCLIName(exe, canonical) {
		return AgyHostProbe{}, adapter.ErrInstallInvalidType
	}
	verStatus, rawVersion, err := boundedCommand(ctx, exe, []string{"--version"}, maxVersionOutBytes, false)
	if err != nil {
		return AgyHostProbe{}, err
	}
	version := strings.TrimSpace(rawVersion)
	if verStatus != 0 || !ValidVersion(version) {
		return AgyHostProbe{}, adapter.ErrInstallInvalidType
	}
	helpStatus, help, err := boundedCommand(ctx, exe, []string{"--help"}, maxHelpOutputBytes, true)
	if err != nil {
		return AgyHostProbe{}, err
	}
	if (helpStatus != 0 && helpStatus != 2) || !hasAgyCLIHelpMarker(help) {
		return AgyHostProbe{}, adapter.ErrInstallInvalidType
	}
	return AgyHostProbe{
		HostKind:        HostKindCLI,
		ObservedVersion: version,
	}, nil
}

// InventoryProfileVersionForKind performs a lightweight capability check on an
// AGY executable matching its expected AgyHostKind.
func InventoryProfileVersionForKind(ctx context.Context, exe string, kind AgyHostKind) bool {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultProbeTimeout)
		defer cancel()
	}
	switch kind {
	case HostKindLanguageServer:
		status, out, err := boundedCommand(ctx, exe, []string{"--help"}, maxHelpOutputBytes, true)
		return err == nil && (status == 0 || status == 2) && hasLanguageServerHelpMarker(out)
	case HostKindCLI:
		status, out, err := boundedCommand(ctx, exe, []string{"--version"}, maxVersionOutBytes, false)
		return err == nil && status == 0 && ValidVersion(strings.TrimSpace(out))
	default:
		return false
	}
}

// ResolveManagedLanguageServers lists all valid, owner-matching (`0|ownerUID`),
// non-symlink, executable managed `language_server` versions under the same
// `<base>/.antigravity-server/bin/` root as pinned, ordered newest SemVer first
// using `semver.CompareDescWithTieBreak` (max 256 directory entries).
func ResolveManagedLanguageServers(pinned string, ownerUID uint32) []string {
	binDir, ok := verifiedManagedServerBinDir(pinned, ownerUID)
	if !ok {
		return nil
	}
	entries, err := os.ReadDir(binDir)
	if err != nil || len(entries) >= maxManagedVersions {
		return nil
	}
	type candidate struct {
		ver  semver.Version
		path string
	}
	candidates := make([]candidate, 0, len(entries))
	for _, entry := range entries {
		verName := entry.Name()
		parsed, err := semver.Parse(verName)
		if err != nil {
			continue
		}
		exe, ok := validateManagedLanguageServerEntry(binDir, verName, ownerUID)
		if !ok {
			continue
		}
		candidates = append(candidates, candidate{ver: parsed, path: exe})
	}
	sort.Slice(candidates, func(i, j int) bool {
		return semver.CompareDescWithTieBreak(candidates[i].ver, candidates[j].ver) < 0
	})
	out := make([]string, len(candidates))
	for i, c := range candidates {
		out[i] = c.path
	}
	return out
}

// IsManagedLanguageServerMatch reports whether candidate is a valid managed
// `language_server` sibling in the same `<base>/.antigravity-server/bin/` root
// as pinned.
func IsManagedLanguageServerMatch(pinned, candidate string, ownerUID uint32) bool {
	binDir, ok := verifiedManagedServerBinDir(pinned, ownerUID)
	if !ok {
		return false
	}
	_, candBinDir, candVer, ok := parseManagedLanguageServerPath(candidate)
	if !ok || binDir != candBinDir {
		return false
	}
	resolved, ok := validateManagedLanguageServerEntry(binDir, candVer, ownerUID)
	return ok && resolved == candidate
}

func verifiedManagedServerBinDir(pinned string, ownerUID uint32) (string, bool) {
	serverDir, binDir, _, ok := parseManagedLanguageServerPath(pinned)
	if !ok {
		return "", false
	}
	realAnc, err := ancestorsAreRealDirs(binDir, false)
	if err != nil || !realAnc {
		return "", false
	}
	if validateSafeOwnedDir(serverDir, ownerUID) != nil || validateSafeOwnedDir(binDir, ownerUID) != nil {
		return "", false
	}
	return binDir, true
}

func validateManagedLanguageServerEntry(binDir, verName string, ownerUID uint32) (string, bool) {
	if !ValidVersion(verName) {
		return "", false
	}
	verDir := filepath.Join(binDir, verName)
	if validateSafeOwnedDir(verDir, ownerUID) != nil {
		return "", false
	}
	exe := filepath.Join(verDir, "language_server")
	id, err := safeCheckFile(exe, []uint32{0, ownerUID})
	if err != nil || id.Mode&0o111 == 0 {
		return "", false
	}
	return exe, true
}

func parseManagedLanguageServerPath(path string) (serverDir, binDir, version string, ok bool) {
	norm, valid := codex.NormalizeLexicalAbsolute(path)
	if !valid || norm != path || filepath.Base(norm) != "language_server" {
		return "", "", "", false
	}
	verDir := filepath.Dir(norm)
	ver := filepath.Base(verDir)
	if !ValidVersion(ver) {
		return "", "", "", false
	}
	bDir := filepath.Dir(verDir)
	if filepath.Base(bDir) != "bin" {
		return "", "", "", false
	}
	sDir := filepath.Dir(bDir)
	if filepath.Base(sDir) != ".antigravity-server" {
		return "", "", "", false
	}
	parent := filepath.Dir(sDir)
	if parent == "" || parent == sDir {
		return "", "", "", false
	}
	return sDir, bDir, ver, true
}

func validateSafeOwnedDir(dir string, ownerUID uint32) error {
	_, err := safeCheckDir(dir, []uint32{0, ownerUID})
	return mapSafeErrToInstallErr(err)
}

func mapSafeErrToInstallErr(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, errSafeInvalidType), errors.Is(err, errSafeOversize):
		return adapter.ErrInstallInvalidType
	case errors.Is(err, errSafeInvalidPerms):
		return adapter.ErrInstallInvalidPermissions
	default:
		return adapter.ErrInstallIO
	}
}

func validateOptionalUserDir(dir string) error {
	norm, ok := codex.NormalizeLexicalAbsolute(dir)
	if !ok {
		return adapter.ErrInstallInvalidType
	}
	uid := currentUID()
	cur := norm
	for {
		st, err := lstatNoFollow(cur)
		if err == nil {
			if st.Mode&unix.S_IFMT != unix.S_IFDIR {
				return adapter.ErrInstallInvalidType
			}
			if cur == norm && (st.Uid != uid || st.Mode&0o022 != 0) {
				return adapter.ErrInstallInvalidPermissions
			}
		} else if !errors.Is(err, errSafeNotFound) {
			return adapter.ErrInstallIO
		}
		if cur == "/" {
			return nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
}

func packageMetadata(path string) (security.FileIdentity, error) {
	norm, ok := codex.NormalizeLexicalAbsolute(path)
	if !ok {
		return security.FileIdentity{}, adapter.ErrInstallInvalidType
	}
	parent := filepath.Dir(norm)
	if parent == "" || parent == norm {
		return security.FileIdentity{}, adapter.ErrInstallInvalidType
	}
	realAnc, err := ancestorsAreRealDirs(parent, false)
	if err != nil {
		return security.FileIdentity{}, adapter.ErrInstallIO
	}
	if !realAnc {
		return security.FileIdentity{}, adapter.ErrInstallInvalidType
	}
	uid := currentUID()
	allowed := []uint32{0, uid}

	st, err := lstatNoFollow(norm)
	if err != nil {
		return security.FileIdentity{}, mapSafeErrToInstallErr(err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG ||
		!uidAllowed(st.Uid, allowed) ||
		st.Mode&0o022 != 0 ||
		st.Mode&0o111 == 0 {
		return security.FileIdentity{}, adapter.ErrInstallInvalidType
	}
	if _, err := safeCheckDir(parent, allowed); err != nil {
		return security.FileIdentity{}, mapSafeErrToInstallErr(err)
	}
	return security.FileIdentityFromStat(&st), nil
}

func validateHostExecutable(path string) (string, error) {
	norm, ok := codex.NormalizeLexicalAbsolute(path)
	if !ok {
		return "", adapter.ErrInstallInvalidType
	}
	parent := filepath.Dir(norm)
	if parent == "" || parent == norm {
		return "", adapter.ErrInstallInvalidType
	}
	realAnc, err := ancestorsAreRealDirs(parent, false)
	if err != nil {
		return "", adapter.ErrInstallIO
	}
	if !realAnc {
		return "", adapter.ErrInstallInvalidType
	}
	uid := currentUID()
	allowed := []uint32{0, uid}
	if _, err := safeCheckDir(parent, allowed); err != nil {
		return "", mapSafeErrToInstallErr(err)
	}
	st, err := lstatNoFollow(norm)
	if err != nil {
		return "", mapSafeErrToInstallErr(err)
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		if !uidAllowed(st.Uid, allowed) {
			return "", adapter.ErrInstallInvalidPermissions
		}
		canonical, err := filepath.EvalSymlinks(norm)
		if err != nil {
			return "", adapter.ErrInstallIO
		}
		if _, err := packageMetadata(canonical); err != nil {
			return "", err
		}
		return canonical, nil
	}
	if _, err := packageMetadata(norm); err != nil {
		return "", err
	}
	return norm, nil
}

func isLanguageServerName(path string) bool {
	return filepath.Base(path) == "language_server"
}

func isPiExecutableBasename(name string) bool {
	return name == "pi" ||
		strings.HasPrefix(name, "pi-") ||
		strings.HasPrefix(name, "pi_") ||
		strings.HasPrefix(name, "pi.")
}

func validAgyCLIName(requested, canonical string) bool {
	isOtherHost := func(p string) bool {
		name := filepath.Base(p)
		return name == "codex" ||
			strings.HasPrefix(name, "codex-") ||
			isPiExecutableBasename(name)
	}
	isAgy := func(p string) bool {
		name := filepath.Base(p)
		return name == "agy" ||
			strings.HasPrefix(name, "agy-") ||
			strings.HasPrefix(name, "agy_") ||
			strings.HasPrefix(name, "agy.")
	}
	return !isOtherHost(requested) &&
		!isOtherHost(canonical) &&
		(isAgy(requested) || isAgy(canonical))
}

func hasAgyCLIHelpMarker(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "agy") &&
		(strings.Contains(lower, "--conversation") ||
			strings.Contains(lower, "--add-dir") ||
			strings.Contains(lower, "antigravity"))
}

func hasLanguageServerHelpMarker(output string) bool {
	return strings.Contains(output, "-app_data_dir") &&
		(strings.Contains(output, "antigravity") || strings.Contains(output, "GeminiDir"))
}

type limitedWriter struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (w *limitedWriter) Write(p []byte) (int, error) {
	rem := w.limit - w.buf.Len()
	if rem > 0 {
		n := min(len(p), rem)
		_, _ = w.buf.Write(p[:n])
	}
	if len(p) > rem {
		w.overflow = true
	}
	// Always consume without blocking the child pipe so Wait completes cleanly.
	return len(p), nil
}

func boundedCommand(ctx context.Context, exe string, args []string, maxBytes int, combineStderr bool) (int, string, error) {
	cmd := exec.CommandContext(ctx, exe, args...)
	out := &limitedWriter{limit: maxBytes}
	cmd.Stdout = out
	if combineStderr {
		cmd.Stderr = out
	} else {
		cmd.Stderr = io.Discard
	}
	err := cmd.Run()
	if ctx.Err() != nil {
		return -1, "", adapter.ErrInstallIO
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), out.buf.String(), nil
		}
		return -1, "", adapter.ErrInstallIO
	}
	return 0, out.buf.String(), nil
}
