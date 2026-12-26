//go:build linux

package testkit

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"evertrace/core/buildinfo"
)

type Binaries struct {
	Dir           string
	BuildID       string
	Evertrace     string
	Evertraced    string
	EvertraceMCP  string
	EvertraceHook string
}

func (b *Binaries) Path(target string) string {
	if b == nil {
		return ""
	}
	switch target {
	case "evertrace":
		return b.Evertrace
	case "evertraced":
		return b.Evertraced
	case "evertrace-mcp":
		return b.EvertraceMCP
	case "evertrace-hook":
		return b.EvertraceHook
	default:
		return ""
	}
}

func (b *Binaries) Require(t testing.TB, target string) string {
	t.Helper()
	p := b.Path(target)
	if p == "" {
		t.Fatalf("testkit.Binaries: binary %q was not built (missing ./cmd/%s)", target, target)
	}
	return p
}

var (
	binsOnce   sync.Once
	cachedBins *Binaries
	cachedErr  error
)

func BuildBinaries(t testing.TB) *Binaries {
	t.Helper()
	binsOnce.Do(func() {
		cachedBins, cachedErr = buildAllBinaries()
	})
	if cachedErr != nil {
		t.Fatalf("testkit.BuildBinaries: %v", cachedErr)
	}
	return cachedBins
}

func CleanupBinaries() {
	if cachedBins != nil && cachedBins.Dir != "" {
		_ = os.RemoveAll(cachedBins.Dir)
	}
}

func RepoRoot() (string, error) {
	if _, file, _, ok := runtime.Caller(0); ok {
		if root, err := walkUpForGoMod(filepath.Dir(file)); err == nil {
			return root, nil
		}
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return walkUpForGoMod(wd)
}

func walkUpForGoMod(start string) (string, error) {
	cur := filepath.Clean(start)
	for {
		if st, err := os.Stat(filepath.Join(cur, "go.mod")); err == nil && !st.IsDir() {
			return cur, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", errors.New("could not locate go.mod in parent directories")
		}
		cur = parent
	}
}

func buildAllBinaries() (*Binaries, error) {
	root, err := RepoRoot()
	if err != nil {
		return nil, fmt.Errorf("locate repo root: %w", err)
	}
	dir, err := os.MkdirTemp("/tmp", "et-bins-*")
	if err != nil {
		return nil, fmt.Errorf("mkdirtemp: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("chmod %s: %w", dir, err)
	}

	buildID := buildinfo.BuildID
	if buildID == "" {
		buildID = "testkit"
	}
	version := buildinfo.Version
	if version == "" {
		version = "0.0.0"
	}

	targets := []string{"evertrace", "evertraced", "evertrace-mcp", "evertrace-hook"}
	var active []string
	for _, name := range targets {
		if cmdTargetExists(filepath.Join(root, "cmd", name)) {
			active = append(active, name)
		}
	}

	ldflags := fmt.Sprintf("-s -w -X evertrace/core/buildinfo.BuildID=%s -X evertrace/core/buildinfo.Version=%s", buildID, version)
	goEnv := withStaticGoEnv(os.Environ())

	type buildRes struct {
		name string
		path string
		err  error
	}
	results := make([]buildRes, len(active))
	var wg sync.WaitGroup
	for i, name := range active {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			outPath := filepath.Join(dir, target)
			cmd := exec.Command("go", "build", "-trimpath", "-ldflags", ldflags, "-o", outPath, "./cmd/"+target)
			cmd.Dir = root
			cmd.Env = goEnv
			var outBuf strings.Builder
			cmd.Stdout = &outBuf
			cmd.Stderr = &outBuf
			err := cmd.Run()
			if err != nil {
				results[idx] = buildRes{
					name: target,
					err:  fmt.Errorf("go build ./cmd/%s: %w\n%s", target, err, strings.TrimSpace(outBuf.String())),
				}
				return
			}
			if err := os.Chmod(outPath, 0o755); err != nil {
				results[idx] = buildRes{name: target, err: fmt.Errorf("chmod %s: %w", outPath, err)}
				return
			}
			st, err := os.Lstat(outPath)
			if err != nil || !st.Mode().IsRegular() {
				results[idx] = buildRes{name: target, err: fmt.Errorf("built %s is not a regular file", outPath)}
				return
			}
			results[idx] = buildRes{name: target, path: outPath}
		}(i, name)
	}
	wg.Wait()

	bins := &Binaries{
		Dir:     dir,
		BuildID: buildID,
	}
	for _, r := range results {
		if r.err != nil {
			_ = os.RemoveAll(dir)
			return nil, r.err
		}
		switch r.name {
		case "evertrace":
			bins.Evertrace = r.path
		case "evertraced":
			bins.Evertraced = r.path
		case "evertrace-mcp":
			bins.EvertraceMCP = r.path
		case "evertrace-hook":
			bins.EvertraceHook = r.path
		}
	}
	return bins, nil
}

func cmdTargetExists(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
			return true
		}
	}
	return false
}

func withStaticGoEnv(base []string) []string {
	out := make([]string, 0, len(base)+1)
	for _, kv := range base {
		if strings.HasPrefix(kv, "CGO_ENABLED=") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "CGO_ENABLED=0")
	return out
}
