package pi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"evertrace/edge/semver"
	"evertrace/hosts/adapter"
)

const (
	maxProbeOutputBytes = 16 * 1024
	shebangHeaderBytes  = 256
)

func ValidVersion(value string) bool {
	return semver.IsValid(value)
}

func DefaultAgentDir(home, envAgentDir string) (string, error) {
	return adapter.ResolveHomeDirFromEnv(home, envAgentDir, filepath.Join(".pi", "agent"), true)
}

func IsExecutableBasename(name string) bool {
	return adapter.IsPrefixedBasename(name, "pi")
}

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

func JSRuntimeName(name string) (string, bool) {
	switch name {
	case "node", "nodejs", "bun":
		return name, true
	default:
		return "", false
	}
}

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
		if resolved, err := adapter.ValidateHostExecutable(candidate); err == nil {
			return resolved, true
		}
	}
	return "", false
}

func (*Adapter) ProbeHost(ctx context.Context, exe, configDir string) (adapter.HostProbe, error) {
	normalized, err := NormalizeExecutablePath(exe)
	if err != nil {
		return adapter.HostProbe{}, err
	}
	canonical, err := adapter.ValidateHostExecutable(normalized)
	if err != nil {
		return adapter.HostProbe{}, err
	}
	if !validPiExecutableName(normalized, canonical) {
		return adapter.HostProbe{}, adapter.ErrInstallInvalidType
	}
	if configDir != "" {
		if err := adapter.ValidateOptionalUserDir(configDir); err != nil {
			return adapter.HostProbe{}, err
		}
	}

	var env []string
	if configDir != "" {
		env = []string{"PI_CODING_AGENT_DIR=" + configDir}
	}

	probeOpts := adapter.ProbeCommandOpts{
		MaxBytes:       maxProbeOutputBytes,
		ExtraEnv:       env,
		FailOnOverflow: true,
	}
	var (
		status      int
		stdout      string
		runtimePath string
	)
	if runtime, ok := ResolveVerifiedShebangRuntime(normalized, canonical); ok {
		runtimePath = runtime
		status, stdout, err = adapter.RunBoundedProbeCommand(ctx, runtime, []string{canonical, "--version"}, probeOpts)
	} else {
		status, stdout, err = adapter.RunBoundedProbeCommand(ctx, normalized, []string{"--version"}, probeOpts)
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
	return !isCodex(requested) && !isCodex(canonical) &&
		(IsExecutableBasename(filepath.Base(requested)) || IsExecutableBasename(filepath.Base(canonical)))
}
