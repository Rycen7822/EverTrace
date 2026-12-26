//go:build linux

package e2e_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"evertrace/internal/buildinfo"
	"evertrace/internal/hostwire"
	"evertrace/internal/testkit"
)

var depBoundForbiddenRe = regexp.MustCompile(
	`^(github\.com/ncruces/go-sqlite3|modernc\.org/sqlite|github\.com/mattn/go-sqlite3)(/|$)` +
		`|^database/sql$` +
		`|(^|/)[^/]*sqlite[^/]*(/|$)` +
		`|^net/http(/|$)` +
		`|^evertrace/internal/(store|sqliteutil|adapter|vector|llm|web)(/|$)`,
)

func depBoundStaticGoEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "CGO_ENABLED=") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, "CGO_ENABLED=0")
}

func depBoundGoListDeps(t *testing.T, pkgPattern string) []string {
	t.Helper()
	root, err := testkit.RepoRoot()
	if err != nil {
		t.Fatalf("RepoRoot: %v", err)
	}
	cmd := exec.Command("go", "list", "-deps", pkgPattern)
	cmd.Dir = root
	cmd.Env = depBoundStaticGoEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps %s failed: %v\n%s", pkgPattern, err, string(out))
	}
	seen := make(map[string]struct{})
	var deps []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		p := strings.TrimSpace(line)
		if p == "" {
			continue
		}
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			deps = append(deps, p)
		}
	}
	sort.Strings(deps)
	return deps
}

func depBoundAssertNoForbiddenDeps(t *testing.T, pkgPattern string) {
	t.Helper()
	deps := depBoundGoListDeps(t, pkgPattern)
	if len(deps) == 0 {
		t.Fatalf("go list -deps %s returned 0 packages", pkgPattern)
	}
	var violations []string
	for _, dep := range deps {
		if depBoundForbiddenRe.MatchString(dep) {
			violations = append(violations, dep)
		}
	}
	if len(violations) > 0 {
		t.Fatalf("package %s violated zero-SQLite/zero-HTTP/zero-store boundary; forbidden deps:\n  - %s",
			pkgPattern, strings.Join(violations, "\n  - "))
	}
	t.Logf("%s: verified %d transitive deps, 0 forbidden", pkgPattern, len(deps))
}

func TestHookZeroDBDependency(t *testing.T) {
	depBoundAssertNoForbiddenDeps(t, "./cmd/evertrace-hook")
	depBoundAssertNoForbiddenDeps(t, "./internal/hostwire/...")
}

func TestMcpZeroDBDependency(t *testing.T) {
	depBoundAssertNoForbiddenDeps(t, "./cmd/evertrace-mcp")
}

func TestAllFourStaticELFBinaries(t *testing.T) {
	root, err := testkit.RepoRoot()
	if err != nil {
		t.Fatalf("RepoRoot: %v", err)
	}
	outDir := testkit.TempDir(t)
	targets := []string{"evertrace", "evertraced", "evertrace-mcp", "evertrace-hook"}
	goEnv := depBoundStaticGoEnv()

	for _, name := range targets {
		name := name
		t.Run(name, func(t *testing.T) {
			binPath := filepath.Join(outDir, name)
			buildCmd := exec.Command(
				"go", "build",
				"-trimpath",
				"-ldflags", "-s -w",
				"-o", binPath,
				"./cmd/"+name,
			)
			buildCmd.Dir = root
			buildCmd.Env = goEnv
			if out, err := buildCmd.CombinedOutput(); err != nil {
				t.Fatalf("static build ./cmd/%s failed: %v\n%s", name, err, string(out))
			}

			// 1. Regular non-symlink executable file (T-40).
			st, err := os.Lstat(binPath)
			if err != nil {
				t.Fatalf("lstat %s: %v", binPath, err)
			}
			if st.Mode()&os.ModeSymlink != 0 {
				t.Fatalf("%s must not be a symlink", binPath)
			}
			if !st.Mode().IsRegular() {
				t.Fatalf("%s must be a regular file, mode=%v", binPath, st.Mode())
			}
			if st.Mode().Perm()&0o111 == 0 {
				t.Fatalf("%s is not executable, mode=%o", binPath, st.Mode().Perm())
			}

			// 2. ELF header magic.
			f, err := os.Open(binPath)
			if err != nil {
				t.Fatalf("open %s: %v", binPath, err)
			}
			var magic [4]byte
			_, readErr := f.Read(magic[:])
			_ = f.Close()
			if readErr != nil || !bytes.Equal(magic[:], []byte{0x7f, 'E', 'L', 'F'}) {
				t.Fatalf("%s is not an ELF binary: magic=%x err=%v", binPath, magic, readErr)
			}

			// 3. `file` confirms static stripped ELF.
			if fileExe, lookErr := exec.LookPath("file"); lookErr == nil {
				fileOut, err := exec.Command(fileExe, "-b", binPath).CombinedOutput()
				if err != nil {
					t.Fatalf("file %s failed: %v\n%s", binPath, err, string(fileOut))
				}
				desc := strings.TrimSpace(string(fileOut))
				if !strings.Contains(desc, "ELF") || !strings.Contains(desc, "statically linked") || !strings.Contains(desc, "stripped") {
					t.Fatalf("%s expected statically linked stripped ELF, got: %s", name, desc)
				}
				t.Logf("%s: size=%d bytes (%.2f MiB) file=%q", name, st.Size(), float64(st.Size())/(1024*1024), desc)
			} else {
				t.Logf("%s: size=%d bytes (%.2f MiB)", name, st.Size(), float64(st.Size())/(1024*1024))
			}

			// 4. `ldd` confirms not a dynamic executable.
			if lddExe, lookErr := exec.LookPath("ldd"); lookErr == nil {
				lddOut, _ := exec.Command(lddExe, binPath).CombinedOutput()
				lddText := strings.TrimSpace(string(lddOut))
				if !strings.Contains(lddText, "not a dynamic executable") && !strings.Contains(lddText, "statically linked") {
					t.Fatalf("%s expected static binary in ldd, got: %s", name, lddText)
				}
			}

			// 5. `--version` succeeds cleanly with zero stderr noise.
			verCmd := exec.Command(binPath, "--version")
			verCmd.Env = []string{}
			var stdout, stderr bytes.Buffer
			verCmd.Stdout = &stdout
			verCmd.Stderr = &stderr
			if err := verCmd.Run(); err != nil {
				t.Fatalf("%s --version failed: %v stderr=%q", name, err, stderr.String())
			}
			if stderr.Len() != 0 {
				t.Fatalf("%s --version wrote unexpected stderr: %q", name, stderr.String())
			}
			wantVer := fmt.Sprintf("%s %s", name, buildinfo.Version)
			if got := strings.TrimSpace(stdout.String()); got != wantVer {
				t.Fatalf("%s --version = %q, want %q", name, got, wantVer)
			}
		})
	}
}

func TestHookColdStartLatencyP95Under5ms(t *testing.T) {
	bins := testkit.BuildBinaries(t)
	hookBin := bins.Require(t, "evertrace-hook")
	env := testkit.NewEnv(t)
	env.PublishSnapshot(t, testkit.SnapshotOptions{
		Generation:   1,
		RecoveryGate: hostwire.RecoveryGateDisabled,
	})

	// Realistic non-EverTrace Codex PreToolUse payload (fast-path 0-IPC exit).
	payload, err := json.Marshal(map[string]any{
		"cwd":             env.Root,
		"hook_event_name": "PreToolUse",
		"model":           "gpt-5",
		"permission_mode": "default",
		"session_id":      "bench-session",
		"tool_input":      map[string]any{"command": "echo hello"},
		"tool_name":       "Bash",
		"tool_use_id":     "tool-bench-1",
		"transcript_path": nil,
		"turn_id":         "turn-bench-1",
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}

	harness := &testkit.HookHarness{
		HookBinary:   hookBin,
		SnapshotPath: env.SnapshotPath,
	}

	// Warm up page cache with 2 runs before measuring 50 cold-start invocations.
	for i := 0; i < 2; i++ {
		res := harness.Invoke(context.Background(), payload)
		if res.Err != nil || res.ExitCode != 0 || res.Stdout != "" || res.Stderr != "" {
			t.Fatalf("warmup %d failed: %+v", i, res)
		}
	}

	const samples = 50
	durations := make([]time.Duration, samples)
	var total time.Duration
	for i := 0; i < samples; i++ {
		res := harness.Invoke(context.Background(), payload)
		if res.Err != nil || res.ExitCode != 0 || res.Stdout != "" || res.Stderr != "" {
			t.Fatalf("sample %d failed: %+v", i, res)
		}
		durations[i] = res.Duration
		total += res.Duration
	}

	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p50 := durations[int(math.Ceil(0.50*samples))-1]
	p95 := durations[int(math.Ceil(0.95*samples))-1]
	maxDur := durations[samples-1]
	mean := total / samples

	t.Logf("evertrace-hook cold-start latency (n=%d): min=%v p50=%v mean=%v p95=%v max=%v",
		samples, durations[0], p50, mean, p95, maxDur)

	const p95Ceiling = 5 * time.Millisecond
	if p95 >= p95Ceiling {
		t.Fatalf("evertrace-hook p95 cold-start latency %v >= ceiling %v (p50=%v max=%v)",
			p95, p95Ceiling, p50, maxDur)
	}
}
