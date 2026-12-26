//go:build linux

package testkit_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"evertrace/core/buildinfo"
	"evertrace/edge/ipc"
	"evertrace/tests/testkit"
)

func TestMain(m *testing.M) {
	code := m.Run()
	testkit.CleanupBinaries()
	os.Exit(code)
}

func TestTestkitShortSunPathLimit(t *testing.T) {
	t.Parallel()

	var cleanedDir string
	t.Run("deeply_nested_subtest_name_one_that_would_bloat_standard_t_tempdir", func(t *testing.T) {
		t.Run("deeply_nested_subtest_name_two_exceeding_one_hundred_eight_bytes_easily", func(t *testing.T) {
			env := testkit.NewEnv(t)
			cleanedDir = env.Root

			if !strings.HasPrefix(env.Root, "/tmp/et-") {
				t.Fatalf("expected /tmp/et-* root, got %q", env.Root)
			}
			if len(env.SocketPath) >= 64 || len(env.SocketPath) >= testkit.LinuxSunPathMax {
				t.Fatalf("expected short socket path (< 64B), got %d bytes: %q", len(env.SocketPath), env.SocketPath)
			}
			st, err := os.Lstat(env.Root)
			if err != nil || st.Mode().Perm() != 0o700 {
				t.Fatalf("expected 0700 temp dir, got st=%v err=%v", st, err)
			}
			srv := env.StartMockUDS(t, buildinfo.Version, ipc.Handlers{})
			if len(srv.SocketPath()) >= 64 {
				t.Fatalf("bound socket path unexpectedly long: %d %q", len(srv.SocketPath()), srv.SocketPath())
			}
			locked := filepath.Join(env.Root, "locked")
			testkit.Mkdir700(t, locked)
			if err := os.Chmod(locked, 0o000); err != nil {
				t.Fatalf("chmod 0000: %v", err)
			}
		})
	})

	if _, err := os.Lstat(cleanedDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected TempDir %s to be removed by t.Cleanup, got err=%v", cleanedDir, err)
	}
}

func TestBuildBinariesCachesOnce(t *testing.T) {
	t.Parallel()
	bins1 := testkit.BuildBinaries(t)
	bins2 := testkit.BuildBinaries(t)
	if bins1 != bins2 {
		t.Fatal("expected BuildBinaries to cache via sync.Once")
	}
	if bins1.EvertraceHook == "" || bins1.EvertraceMCP == "" {
		t.Fatalf("expected thin binaries to be built: %+v", bins1)
	}
}

func TestHermeticGitRepoAndWorktrees(t *testing.T) {
	t.Setenv("GIT_AUTHOR_NAME", "Poisoned External Author")
	t.Setenv("GIT_AUTHOR_EMAIL", "poison@example.invalid")
	t.Setenv("GIT_DIR", "/nonexistent/poisoned.git")
	t.Setenv("GIT_WORK_TREE", "/nonexistent/poisoned-wt")

	root := testkit.TempDir(t)
	repoA := testkit.InitGitRepo(t, filepath.Join(root, "repo-a"))
	repoB := testkit.InitGitRepo(t, filepath.Join(root, "repo-b"))

	shaA := repoA.CommitFile(t, "README.md", []byte("hello evertrace\n"), "initial commit")
	shaB := repoB.CommitFile(t, "README.md", []byte("hello evertrace\n"), "initial commit")
	if shaA != shaB || len(shaA) != 40 {
		t.Fatalf("expected deterministic identical SHAs across hermetic repos, got %q vs %q", shaA, shaB)
	}
	wantAuthor := testkit.DefaultGitAuthorName + " <" + testkit.DefaultGitAuthorEmail + ">"
	if author := repoA.Run(t, "log", "-1", "--format=%an <%ae>"); author != wantAuthor {
		t.Fatalf("unexpected git author: %q", author)
	}

	wtDir := filepath.Join(root, "wt-feature")
	wt := repoA.AddWorktree(t, wtDir, "feat-test")
	if wtSHA := wt.CommitFile(t, "feature.txt", []byte("worktree change\n"), "add feature"); wtSHA == shaA {
		t.Fatal("expected worktree commit to advance HEAD")
	}
	if wtList := repoA.Run(t, "worktree", "list", "--porcelain"); !strings.Contains(wtList, wtDir) {
		t.Fatalf("expected worktree list to include %s:\n%s", wtDir, wtList)
	}

	repoA.SetRemote(t, "origin", "https://example.test:443/evertrace/repo.git")
	if got := repoA.Run(t, "remote", "get-url", "origin"); got != "https://example.test:443/evertrace/repo.git" {
		t.Fatalf("unexpected remote url: %q", got)
	}

	if corrupted := repoB.CorruptObjects(t); corrupted == 0 {
		t.Fatal("expected at least 1 object corrupted")
	}
	if _, _, err := repoB.RunRaw("cat-file", "-p", shaB); err == nil {
		t.Fatal("expected cat-file to fail after CorruptObjects")
	}
}

func TestProviderStubQueueFallbackResetAndHang(t *testing.T) {
	t.Parallel()
	stub := testkit.NewProviderStub(t,
		testkit.OpenAIChatResponse(`{"ok":1}`, 10, 20, 5),
		testkit.FaultResponse(http.StatusTooManyRequests, "120"),
	)
	post := func(path, body string) (int, http.Header, string) {
		t.Helper()
		resp, err := http.Post(stub.BaseURL(path), "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header, string(raw)
	}

	if code, _, body := post("/v1/chat/completions", `{"n":1}`); code != http.StatusOK || !strings.Contains(body, `"reasoning_tokens":5`) {
		t.Fatalf("unexpected first queued response: code=%d body=%s", code, body)
	}
	if code, hdr, _ := post("/v1/chat/completions", `{"n":2}`); code != http.StatusTooManyRequests || hdr.Get("Retry-After") != "120" {
		t.Fatalf("unexpected fault response: code=%d retry-after=%q", code, hdr.Get("Retry-After"))
	}
	if stub.RequestCount() != 2 {
		t.Fatalf("expected 2 captured requests, got %d", stub.RequestCount())
	}
	if last, ok := stub.LastRequest(); !ok || last.Path != "/v1/chat/completions" || last.BodyJSON(t)["n"].(float64) != 2 {
		t.Fatalf("unexpected LastRequest: ok=%v req=%+v", ok, last)
	}

	stub.SetFallback(testkit.JSONResponse(http.StatusAccepted, `{"fallback":true}`))
	stub.Reset()
	if stub.RequestCount() != 0 {
		t.Fatalf("expected 0 requests after Reset, got %d", stub.RequestCount())
	}
	if _, ok := stub.LastRequest(); ok {
		t.Fatal("expected LastRequest false after Reset")
	}
	if code, _, body := post("/v1/fallback", `{}`); code != http.StatusAccepted || !strings.Contains(body, `"fallback":true`) {
		t.Fatalf("expected fallback after Reset, got code=%d body=%s", code, body)
	}
	stub.Enqueue(testkit.JSONResponse(http.StatusCreated, `{"enqueued":true}`))
	if code, _, body := post("/v1/enqueued", `{}`); code != http.StatusCreated || !strings.Contains(body, `"enqueued":true`) {
		t.Fatalf("expected enqueued before fallback, got code=%d body=%s", code, body)
	}

	stHang := testkit.NewProviderStub(t, testkit.HangingResponse())
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, stHang.BaseURL("/v1/hang"), nil)
	if _, err := http.DefaultClient.Do(req); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on hanging stub, got %v", err)
	}
	stHang.Close()
}

func TestCanaryScannerZeroLeakAndDetection(t *testing.T) {
	t.Parallel()

	secretA := "CANARY_SUPER_SECRET_TOKEN_9f8e7d6c5b4a"
	secretB := "sk-live-canary-1234567890abcdef"
	scanner := testkit.NewCanaryScanner(secretA, secretB)

	dir := testkit.TempDir(t)
	testkit.WriteFile600(t, filepath.Join(dir, "clean.log"), []byte("nothing secret here [REDACTED]\n"))
	scanner.AssertNoLeaksInDir(t, dir)
	scanner.AssertNoLeaksInStrings(t, map[string]string{"stdout": "clean output", "stderr": ""})

	chunkBoundaryPayload := append(bytes.Repeat([]byte("A"), 64*1024-8), []byte(secretA)...)
	chunkBoundaryPayload = append(chunkBoundaryPayload, bytes.Repeat([]byte("B"), 8192)...)
	leakedFile := filepath.Join(dir, "sub", "large.bin")
	testkit.WriteFile600(t, leakedFile, chunkBoundaryPayload)

	badNameFile := filepath.Join(dir, "sub", "prefix-"+secretB+".txt")
	testkit.WriteFile600(t, badNameFile, []byte("clean body"))

	seedDir := filepath.Join(dir, "fixtures")
	testkit.WriteFile600(t, filepath.Join(seedDir, "input.jsonl"), []byte(secretA+"\n"))

	leaks, err := scanner.ScanDir(dir, seedDir)
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	if len(leaks) != 2 {
		t.Fatalf("expected 2 leaks (chunk-boundary + filename, excluding seedDir), got %d: %+v", len(leaks), leaks)
	}
	var sawContent, sawName bool
	for _, lk := range leaks {
		if lk.Kind == "file_content" && lk.Source == leakedFile && lk.Offset == 64*1024-8 && lk.Canary == secretA {
			sawContent = true
		}
		if lk.Kind == "file_name" && lk.Source == badNameFile && lk.Canary == secretB {
			sawName = true
		}
	}
	if !sawContent || !sawName {
		t.Fatalf("missing expected leak kinds: sawContent=%v sawName=%v leaks=%+v", sawContent, sawName, leaks)
	}
	if bufLeaks := scanner.ScanString("err_msg", "failed with "+secretB); len(bufLeaks) != 1 {
		t.Fatalf("expected 1 string leak, got %+v", bufLeaks)
	}
}

func TestFakeClockDeterminism(t *testing.T) {
	t.Parallel()
	start := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	clk := testkit.NewFakeClock(start)
	if !clk.Now().Equal(start) {
		t.Fatalf("expected %v, got %v", start, clk.Now())
	}
	clk.Advance(5 * time.Minute)
	if clk.Now().Sub(start) != 5*time.Minute {
		t.Fatalf("unexpected delta: %v", clk.Now().Sub(start))
	}
	if clk.UnixMicro() != start.Add(5*time.Minute).UnixMicro() {
		t.Fatalf("unexpected UnixMicro: %d", clk.UnixMicro())
	}
	next := start.Add(2 * time.Hour)
	clk.Set(next)
	if !clk.Now().Equal(next) {
		t.Fatalf("expected %v, got %v", next, clk.Now())
	}
}
