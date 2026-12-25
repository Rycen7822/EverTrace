//go:build linux

package testkit_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"evertrace/internal/adapter"
	"evertrace/internal/adapter/agy"
	"evertrace/internal/adapter/codex"
	"evertrace/internal/adapter/pi"
	"evertrace/internal/buildinfo"
	"evertrace/internal/config"
	"evertrace/internal/hostwire"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/ipc"
	"evertrace/internal/llm"
	"evertrace/internal/model"
	"evertrace/internal/security"
	"evertrace/internal/testkit"
)

func TestMain(m *testing.M) {
	if os.Getenv("TESTKIT_FAKE_DAEMON") == "1" {
		os.Exit(runFakeDaemonHelper(os.Args[1:]))
	}
	code := m.Run()
	testkit.CleanupBinaries()
	os.Exit(code)
}

// runFakeDaemonHelper acts as a minimal real-UDS subprocess daemon so we can
// thoroughly test DaemonProcess (StartDaemon, WaitReady, Health, Maintenance,
// TriggerConfigReload, SIGTERM shutdown, and log capture) even before cmd/evertraced lands.
func runFakeDaemonHelper(args []string) int {
	var (
		cfgPath     string
		maintenance bool
		browseOnly  bool
	)
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--config":
			if i+1 < len(args) {
				cfgPath = args[i+1]
				i++
			}
		case "--maintenance":
			maintenance = true
		case "--browse-only":
			browseOnly = true
		}
	}
	if cfgPath == "" {
		fmt.Fprintln(os.Stderr, "fake-daemon: missing --config")
		return 1
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fake-daemon: read config: %v\n", err)
		return 1
	}
	eff, err := config.ParseTOML(string(raw))
	if err != nil {
		fmt.Fprintf(os.Stderr, "fake-daemon: parse config: %v\n", err)
		return 1
	}
	dataDir, err := ipc.ResolveDataDirFromEnv(eff.Config().Runtime.DataDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fake-daemon: resolve data_dir: %v\n", err)
		return 1
	}

	buildID := buildinfo.Version
	if buildID == "" {
		buildID = "0.0.0"
	}
	srv, err := ipc.BindServer(dataDir, ipc.DefaultServerOptions(buildID))
	if err != nil {
		fmt.Fprintf(os.Stderr, "fake-daemon: BindServer: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stdout, "fake-daemon ready browse_only=%v maintenance=%v\n", browseOnly, maintenance)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	mode := ipc.HealthModeNormal
	if maintenance {
		mode = ipc.HealthModeMaintenance
	}
	cfgHashHex := eff.HashHex()
	var cfgHashBytes [32]byte
	for i := range cfgHashBytes {
		cfgHashBytes[i] = byte(i + 1)
	}
	var reloads atomic.Int32

	handler := ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			switch cmd.Kind {
			case ipc.CommandHealth:
				return ipc.Response{
					Kind: ipc.ResponseHealth,
					Health: &ipc.HealthResponse{
						ProtocolVersion:     ipc.ProtocolVersion,
						Mode:                mode,
						ConfigVersion:       1,
						EffectiveConfigHash: cfgHashHex,
						AlgorithmRevision:   1,
					},
				}, nil
			case ipc.CommandConfigReload:
				reloads.Add(1)
				return ipc.Response{
					Kind: ipc.ResponseConfigReload,
					ConfigReload: &ipc.ConfigReloadResponse{
						ActiveHash: cfgHashBytes,
						Outcome:    ipc.ConfigReloadApplied,
					},
				}, nil
			default:
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unsupported fake daemon command")
			}
		},
	}

	if err := srv.Serve(ctx, handler); err != nil {
		fmt.Fprintf(os.Stderr, "fake-daemon: serve error: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stderr, "fake-daemon clean exit reloads=%d\n", reloads.Load())
	return 0
}

// TestTestkitShortSunPathLimit satisfies Trap T-42: verifies TempDir and NewEnv
// produce ultra-short /tmp/et-* socket paths (<< 108B Linux UNIX_PATH_MAX) even
// inside deeply nested subtests, with 0700 permissions and deterministic cleanup.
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
			if len(env.SocketPath) >= 64 {
				t.Fatalf("expected socket path << 108B (< 64B), got %d bytes: %q", len(env.SocketPath), env.SocketPath)
			}
			if len(env.SocketPath) >= testkit.LinuxSunPathMax {
				t.Fatalf("socket path exceeds UNIX_PATH_MAX: %d", len(env.SocketPath))
			}

			st, err := os.Lstat(env.Root)
			if err != nil {
				t.Fatalf("lstat root: %v", err)
			}
			if st.Mode().Perm() != 0o700 {
				t.Fatalf("expected 0700 temp dir, got %04o", st.Mode().Perm())
			}

			// Verify a real Unix domain socket actually binds cleanly here.
			srv := env.StartMockUDS(t, buildinfo.Version, ipc.Handlers{})
			if len(srv.SocketPath()) >= 64 {
				t.Fatalf("bound socket path unexpectedly long: %d %q", len(srv.SocketPath()), srv.SocketPath())
			}

			// Verify cleanup still removes unreadable 0000 subdirs created during fault injection.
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

func TestBuildBinariesAndThinBinarySmoke(t *testing.T) {
	t.Parallel()

	bins1 := testkit.BuildBinaries(t)
	bins2 := testkit.BuildBinaries(t)
	if bins1 != bins2 {
		t.Fatal("expected BuildBinaries to cache via sync.Once")
	}
	if bins1.EvertraceHook == "" || bins1.EvertraceMCP == "" {
		t.Fatalf("expected existing thin binaries to be built: %+v", bins1)
	}

	for name, binPath := range map[string]string{
		"evertrace-hook": bins1.EvertraceHook,
		"evertrace-mcp":  bins1.EvertraceMCP,
	} {
		st, err := os.Lstat(binPath)
		if err != nil {
			t.Fatalf("lstat %s: %v", name, err)
		}
		if !st.Mode().IsRegular() {
			t.Fatalf("%s must be a regular file (not symlink)", name)
		}
		out, err := exec.Command(binPath, "--version").CombinedOutput()
		if err != nil {
			t.Fatalf("%s --version failed: %v\n%s", name, err, out)
		}
		if !strings.HasPrefix(string(out), name+" ") {
			t.Fatalf("%s --version unexpected output: %q", name, string(out))
		}
	}
}

func TestDaemonProcessLifecycleHealthReloadAndSIGTERM(t *testing.T) {
	t.Parallel()

	t.Run("normal_browse_only_reload_and_sigterm", func(t *testing.T) {
		t.Parallel()
		env := testkit.NewEnv(t)
		dp := testkit.StartDaemon(t, env, testkit.DaemonOptions{
			Binary:     os.Args[0],
			BrowseOnly: true,
			Env:        []string{"TESTKIT_FAKE_DAEMON=1"},
		})

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		h, err := dp.Health(ctx)
		if err != nil {
			t.Fatalf("Health: %v", err)
		}
		if h.Mode != ipc.HealthModeNormal || !h.Validate() {
			t.Fatalf("unexpected normal health: %+v", h)
		}

		reloadResp, err := dp.TriggerConfigReload(ctx)
		if err != nil {
			t.Fatalf("TriggerConfigReload: %v", err)
		}
		if reloadResp.Outcome != ipc.ConfigReloadApplied {
			t.Fatalf("expected ConfigReloadApplied, got %q", reloadResp.Outcome)
		}

		if err := dp.Stop(3 * time.Second); err != nil {
			t.Fatalf("Stop(SIGTERM) returned error: %v\nlogs=%s", err, dp.Logs())
		}
		if !strings.Contains(dp.Stdout(), "browse_only=true") {
			t.Fatalf("expected captured stdout to record browse_only=true, got %q", dp.Stdout())
		}
		if !strings.Contains(dp.Stderr(), "reloads=1") {
			t.Fatalf("expected captured stderr to record reloads=1, got %q", dp.Stderr())
		}
		if _, err := os.Lstat(env.SocketPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected socket to be unlinked on clean SIGTERM, err=%v", err)
		}
	})

	t.Run("maintenance_mode_readiness", func(t *testing.T) {
		t.Parallel()
		env := testkit.NewEnv(t)
		dp := testkit.StartDaemon(t, env, testkit.DaemonOptions{
			Binary:      os.Args[0],
			Maintenance: true,
			Env:         []string{"TESTKIT_FAKE_DAEMON=1"},
		})

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		h, err := dp.Health(ctx)
		if err != nil {
			t.Fatalf("Health in maintenance mode: %v", err)
		}
		if h.Mode != ipc.HealthModeMaintenance {
			t.Fatalf("expected HealthModeMaintenance, got %q", h.Mode)
		}
		if err := dp.Stop(3 * time.Second); err != nil {
			t.Fatalf("Stop maintenance daemon: %v", err)
		}
	})
}

func TestHermeticGitRepoAndWorktrees(t *testing.T) {
	// Deliberately poison inherited git env to prove HermeticGitEnv isolates completely.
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

	author := repoA.Run(t, "log", "-1", "--format=%an <%ae>")
	if author != testkit.DefaultGitAuthorName+" <"+testkit.DefaultGitAuthorEmail+">" {
		t.Fatalf("unexpected git author: %q", author)
	}

	wtDir := filepath.Join(root, "wt-feature")
	wt := repoA.AddWorktree(t, wtDir, "feat-test")
	wtSHA := wt.CommitFile(t, "feature.txt", []byte("worktree change\n"), "add feature")
	if wtSHA == shaA {
		t.Fatal("expected worktree commit to advance HEAD")
	}
	wtList := repoA.Run(t, "worktree", "list", "--porcelain")
	if !strings.Contains(wtList, wtDir) {
		t.Fatalf("expected worktree list to include %s:\n%s", wtDir, wtList)
	}

	repoA.SetRemote(t, "origin", "https://example.test:443/evertrace/repo.git")
	if got := repoA.Run(t, "remote", "get-url", "origin"); got != "https://example.test:443/evertrace/repo.git" {
		t.Fatalf("unexpected remote url: %q", got)
	}

	repoA.RemoveWorktree(t, wtDir, false)
	if _, err := os.Stat(wtDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected removed worktree dir to be gone, err=%v", err)
	}

	// CorruptObjects must break object reads cleanly.
	corrupted := repoB.CorruptObjects(t)
	if corrupted == 0 {
		t.Fatal("expected at least 1 object corrupted")
	}
	if _, _, err := repoB.RunRaw("cat-file", "-p", shaB); err == nil {
		t.Fatal("expected cat-file to fail after CorruptObjects")
	}
}

func TestThreeHostFixtureGenerators(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("codex_rollout_session_index_and_state_db", func(t *testing.T) {
		t.Parallel()
		base := testkit.TempDir(t)
		fx := testkit.NewCodexFixtureRoot(t, base)
		ts := time.Date(2026, 10, 18, 12, 0, 0, 0, time.UTC)

		mainRes := fx.WriteRollout(t, testkit.CodexRolloutSpec{
			Timestamp: ts,
			Cwd:       "/work/evertrace",
			Git: &testkit.CodexGitMeta{
				CommitHash:    "deadbeef",
				Branch:        "main",
				RepositoryURL: "https://example.test/evertrace.git",
			},
			Records: []testkit.CodexRecord{
				testkit.CodexUserMessage(ts.Add(time.Second), "Check tests"),
				testkit.CodexItemCompletedUserMessage(ts.Add(2*time.Second), "t1", "u1", "m1", "Run go test"),
				testkit.CodexItemCompletedAgentMessage(ts.Add(3*time.Second), "t1", "u1", "a1", "All green"),
				testkit.CodexCommandExecution(ts.Add(4*time.Second), "t1", "u1", "c1", []string{"go", "test"}, "/work/evertrace", 0),
			},
		})
		subRes := fx.WriteRollout(t, testkit.CodexRolloutSpec{
			Timestamp:     ts.Add(time.Minute),
			Cwd:           "/work/evertrace",
			RolloutID:     testkit.NewLowerUUIDv7(t),
			IsSubagent:    true,
			AgentNickname: "verifier",
			AgentRole:     "qa",
			Records:       []testkit.CodexRecord{testkit.CodexAgentMessage(ts.Add(61*time.Second), "Subagent done")},
		})

		fx.WriteSessionIndex(t, []testkit.CodexSessionIndexEntry{
			{ID: mainRes.ThreadID, ThreadName: "Main Codex Title"},
		})
		fx.WriteStateDB(t, []testkit.CodexStateThreadRow{
			{ID: mainRes.ThreadID, Title: "Fallback Main"},
			{ID: subRes.ThreadID, Title: "Verify Wave 4", AgentNickname: "verifier", AgentRole: "qa", ThreadSource: "subagent"},
		})

		a := codex.New()
		defer a.Close()

		root, err := security.OpenExternalSource(fx.SessionsDir)
		if err != nil {
			t.Fatalf("OpenExternalSource codex: %v", err)
		}
		defer root.Close()

		page, err := a.WalkPage(root, fx.SessionsDir, "", 16, adapter.WalkBudget{MaxEntries: 128, Deadline: time.Now().Add(5 * time.Second)})
		if err != nil {
			t.Fatalf("codex WalkPage: %v", err)
		}
		if len(page.Entries) != 2 || !page.Exhausted {
			t.Fatalf("expected 2 codex entries exhausted, got %+v", page)
		}

		var cands []adapter.SessionCandidate
		for _, entry := range page.Entries {
			cand, err := a.ReadHeader(root, fx.SessionsDir, entry.RelPath, entry.FileID)
			if err != nil {
				t.Fatalf("codex ReadHeader(%s): %v", entry.RelPath, err)
			}
			cands = append(cands, cand)
		}
		a.EnrichBatch(ctx, fx.SessionsDir, cands)

		byID := make(map[string]adapter.SessionCandidate, len(cands))
		for _, c := range cands {
			byID[c.SessionID] = c
		}
		if byID[mainRes.ThreadID].Title != "Main Codex Title" || byID[mainRes.ThreadID].IsSubagent {
			t.Fatalf("unexpected enriched main codex candidate: %+v", byID[mainRes.ThreadID])
		}
		if !byID[subRes.ThreadID].IsSubagent {
			t.Fatalf("expected subagent flag true: %+v", byID[subRes.ThreadID])
		}

		// Verify every line in main rollout classifies cleanly under real Codex adapter.
		rawLines, err := os.ReadFile(mainRes.AbsPath)
		if err != nil {
			t.Fatalf("read main rollout: %v", err)
		}
		for i, line := range bytes.Split(bytes.TrimSpace(rawLines), []byte{'\n'}) {
			rec, err := a.ClassifyRecord(line)
			if err != nil || rec.Unsupported {
				t.Fatalf("codex ClassifyRecord line %d failed: rec=%+v err=%v", i, rec, err)
			}
		}
	})

	t.Run("pi_standard_flat_fork_vs_subagent_and_trust_json", func(t *testing.T) {
		t.Parallel()
		base := testkit.TempDir(t)
		fx := testkit.NewPiFixtureRoot(t, base)
		ts := time.Date(2026, 12, 10, 8, 0, 0, 0, time.UTC)

		parent := fx.WriteSession(t, testkit.PiSessionSpec{
			SessionID: "parent1",
			Timestamp: ts,
			Cwd:       "/work/proj",
			Records: []testkit.PiRecord{
				testkit.PiUserMessage("m1", ts.Add(time.Second), "Initial prompt"),
				testkit.PiAssistantMessage("m2", ts.Add(2*time.Second), "Working on it"),
				testkit.PiSessionInfo("s1", ts.Add(3*time.Second), "Renamed Pi Session"),
			},
		})
		fork := fx.WriteForkSession(t, parent, testkit.PiSessionSpec{
			SessionID: "fork1",
			Timestamp: ts.Add(time.Minute),
			Cwd:       "/work/proj",
			Records:   []testkit.PiRecord{testkit.PiUserMessage("f1", ts.Add(61*time.Second), "Fork follow-up")},
		})
		sub := fx.WriteSubagentSession(t, parent, "", testkit.PiSessionSpec{
			SessionID: "sub1",
			Timestamp: ts.Add(2 * time.Minute),
			Cwd:       "/work/proj",
			Records:   []testkit.PiRecord{testkit.PiUserMessage("c1", ts.Add(121*time.Second), "Subagent task")},
		})
		flatDir := filepath.Join(base, "custom-flat-sessions")
		flat := fx.WriteSession(t, testkit.PiSessionSpec{
			SessionID: "flat1",
			Timestamp: ts.Add(3 * time.Minute),
			Cwd:       "/work/flat",
			Flat:      true,
			FlatDir:   flatDir,
			Records:   []testkit.PiRecord{testkit.PiUserMessage("fl1", ts.Add(181*time.Second), "Flat dir session")},
		})

		fx.WriteTrustJSON(t, map[string]*bool{
			"/work/proj":           testkit.BoolPtr(true),
			"/work/proj/untrusted": testkit.BoolPtr(false),
			"/work/proj/inherited": nil,
		})

		a := pi.New()
		stdRoot, err := security.OpenExternalSource(fx.SessionsDir)
		if err != nil {
			t.Fatalf("OpenExternalSource pi std: %v", err)
		}
		defer stdRoot.Close()

		page, err := a.WalkPage(stdRoot, fx.SessionsDir, "", 16, adapter.WalkBudget{MaxEntries: 64, Deadline: time.Now().Add(5 * time.Second)})
		if err != nil || len(page.Entries) != 2 {
			t.Fatalf("pi std WalkPage got %+v err=%v", page, err)
		}

		parentID, err := stdRoot.ProbeRegularFile(ctx, parent.RelPath)
		if err != nil || parentID == nil {
			t.Fatalf("probe parent: %v %v", parentID, err)
		}
		parentCand, err := a.ReadHeader(stdRoot, fx.SessionsDir, parent.RelPath, *parentID)
		if err != nil || parentCand.Title != "Renamed Pi Session" || parentCand.IsSubagent {
			t.Fatalf("unexpected parent cand: %+v err=%v", parentCand, err)
		}

		forkID, err := stdRoot.ProbeRegularFile(ctx, fork.RelPath)
		if err != nil || forkID == nil {
			t.Fatalf("probe fork: %v %v", forkID, err)
		}
		forkCand, err := a.ReadHeader(stdRoot, fx.SessionsDir, fork.RelPath, *forkID)
		if err != nil || forkCand.IsSubagent || !forkCand.HasParentSession {
			t.Fatalf("same-dir /fork must have IsSubagent=false, HasParentSession=true: %+v err=%v", forkCand, err)
		}

		subRoot, err := security.OpenExternalSource(sub.RootDir)
		if err != nil {
			t.Fatalf("OpenExternalSource pi sub: %v", err)
		}
		defer subRoot.Close()
		subID, err := subRoot.ProbeRegularFile(ctx, sub.RelPath)
		if err != nil || subID == nil {
			t.Fatalf("probe sub: %v %v", subID, err)
		}
		subCand, err := a.ReadHeader(subRoot, sub.RootDir, sub.RelPath, *subID)
		if err != nil || !subCand.IsSubagent || !subCand.HasParentSession {
			t.Fatalf("cross-dir subagent must have IsSubagent=true: %+v err=%v", subCand, err)
		}

		flatRoot, err := security.OpenExternalSource(flat.RootDir)
		if err != nil {
			t.Fatalf("OpenExternalSource pi flat: %v", err)
		}
		defer flatRoot.Close()
		flatPage, err := a.WalkPage(flatRoot, flat.RootDir, "", 16, adapter.WalkBudget{MaxEntries: 64, Deadline: time.Now().Add(5 * time.Second)})
		if err != nil || len(flatPage.Entries) != 1 {
			t.Fatalf("pi flat WalkPage got %+v err=%v", flatPage, err)
		}

		// Verify trust.json precedence via real pi.Adapter.ReadTrust.
		trTrusted, err := a.ReadTrust(ctx, adapter.TrustRoots{HostConfigDir: fx.AgentDir, WorkspacePath: "/work/proj/inherited"})
		if err != nil || trTrusted.State != model.TrustTrusted {
			t.Fatalf("expected inherited null -> Trusted, got %+v err=%v", trTrusted, err)
		}
		trRevoked, err := a.ReadTrust(ctx, adapter.TrustRoots{HostConfigDir: fx.AgentDir, WorkspacePath: "/work/proj/untrusted/sub"})
		if err != nil || trRevoked.State != model.TrustUntrusted {
			t.Fatalf("expected explicit false -> Untrusted, got %+v err=%v", trRevoked, err)
		}
	})

	t.Run("agy_transcripts_summaries_db_and_projects", func(t *testing.T) {
		t.Parallel()
		base := testkit.TempDir(t)
		fx := testkit.NewAgyFixtureRoot(t, base)
		ts := time.Date(2026, 12, 8, 9, 35, 26, 0, time.UTC)

		rootTx := fx.WriteTranscript(t, testkit.AgyTranscriptSpec{
			CreatedAt: ts,
			Records: []testkit.AgyRecord{
				testkit.AgyUserInput(0, ts, "<USER_REQUEST>Build testkit</USER_REQUEST>"),
				testkit.AgyPlannerResponse(1, ts.Add(time.Second), "Implementing testkit now."),
			},
		})
		childTx := fx.WriteTranscript(t, testkit.AgyTranscriptSpec{
			CreatedAt: ts.Add(time.Minute),
			Records: []testkit.AgyRecord{
				testkit.AgyUserInput(0, ts.Add(time.Minute), "Verify fixtures"),
			},
		})

		fx.WriteProjectJSON(t, "proj-et", []string{"file:///work/evertrace"})
		fx.WriteSummariesDB(t, []testkit.AgySummaryRow{
			{
				ConversationID: rootTx.ConversationID,
				WorkspaceURIs:  []string{"file:///work/evertrace"},
				ProjectID:      "proj-et",
				Title:          "Testkit Wave 4",
			},
			{
				ConversationID:       childTx.ConversationID,
				WorkspaceURIs:        []string{"file:///home/u/.gemini/antigravity/worktrees/root/wt1"},
				ProjectID:            "proj-et",
				ParentConversationID: rootTx.ConversationID,
				NestingDepth:         1,
				AgentName:            "w4-verifier",
			},
		}, true)

		a := agy.New()
		defer a.Close()

		// Both compact and full paths must canonicalize to transcript.jsonl.
		locFull, err := a.CanonicalizeTranscript(rootTx.FullPath)
		if err != nil || locFull.RelPath != rootTx.RelPath || locFull.WitnessRelPath != rootTx.WitnessFullRelPath {
			t.Fatalf("unexpected AGY canonicalization: %+v err=%v", locFull, err)
		}

		brainRoot, err := security.OpenExternalSource(fx.BrainDir)
		if err != nil {
			t.Fatalf("OpenExternalSource agy: %v", err)
		}
		defer brainRoot.Close()

		page, err := a.WalkPage(brainRoot, fx.BrainDir, "", 16, adapter.WalkBudget{MaxEntries: 64, Deadline: time.Now().Add(5 * time.Second)})
		if err != nil || len(page.Entries) != 2 || !page.Exhausted {
			t.Fatalf("agy WalkPage got %+v err=%v", page, err)
		}

		var cands []adapter.SessionCandidate
		for _, entry := range page.Entries {
			cand, err := a.ReadHeader(brainRoot, fx.BrainDir, entry.RelPath, entry.FileID)
			if err != nil {
				t.Fatalf("agy ReadHeader: %v", err)
			}
			cands = append(cands, cand)
		}
		a.EnrichBatch(ctx, fx.BrainDir, cands)

		byID := make(map[string]adapter.SessionCandidate, len(cands))
		for _, c := range cands {
			byID[c.SessionID] = c
		}
		if byID[rootTx.ConversationID].Title != "Testkit Wave 4" || byID[rootTx.ConversationID].IsSubagent {
			t.Fatalf("unexpected AGY root cand: %+v", byID[rootTx.ConversationID])
		}
		childCand := byID[childTx.ConversationID]
		if !childCand.IsSubagent || !childCand.HasParentSession ||
			childCand.Title != "Testkit Wave 4 · w4-verifier" ||
			childCand.WorkspaceHint != "/work/evertrace" {
			t.Fatalf("unexpected AGY child cand: %+v", childCand)
		}
	})
}

func TestProviderStubAndDynamicFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	envLookup := func(k string) (string, bool) {
		if k == "TEST_API_KEY" {
			return "sk-test-token", true
		}
		return "", false
	}

	mustBaseURL := func(raw string) config.ValidatedBaseUrl {
		u, err := config.ParseBaseURL(raw)
		if err != nil {
			t.Fatalf("ParseBaseURL(%q): %v", raw, err)
		}
		return u
	}
	mustDur := func(s string) config.DurationValue {
		d, err := config.ParseDuration(s)
		if err != nil {
			t.Fatalf("ParseDuration(%q): %v", s, err)
		}
		return d
	}

	summaryPayload := `{"approach":"1. Verified","key_insight":"All three protocols work","outcome_score":92,"completeness":"complete","atoms":[]}`
	in := llm.EpisodeTrajectoryInput{
		ConversationStartTime: llm.FormatPromptTimestamp(1_796_469_600_000_000),
		Messages: []llm.EpisodeTrajectoryItem{
			{Idx: 0, Role: "user", Timestamp: llm.FormatPromptTimestamp(1_796_469_600_000_000), Text: "Run verification"},
		},
	}

	t.Run("three_llm_wire_protocols_and_request_capture", func(t *testing.T) {
		t.Parallel()
		stub := testkit.NewProviderStub(t,
			testkit.OpenAIChatResponse(summaryPayload, 100, 1200, 1000),
			testkit.OpenAIResponsesResponse(summaryPayload, 200, 500, 300),
			testkit.AnthropicMessagesResponse(summaryPayload, 50, 80, 20, 30),
		)

		// 1. openai_compatible
		cfg1 := config.DefaultConfig().Llm
		cfg1.Provider = "openai_compatible"
		cfg1.BaseURL = mustBaseURL(stub.BaseURL("/v1"))
		cfg1.Model = "gpt-5-mini"
		cfg1.APIKeyEnv = "TEST_API_KEY"
		c1, err := llm.NewSemanticClient(cfg1, llm.WithEnvLookup(envLookup))
		if err != nil {
			t.Fatalf("NewSemanticClient openai_compatible: %v", err)
		}
		_, u1, err := c1.DeriveEpisodeSummary(ctx, in, nil)
		if err != nil || u1.InputTokens != 100 || u1.OutputTokens != 200 {
			t.Fatalf("openai_compatible failed: usage=%+v err=%v", u1, err)
		}

		// 2. openai_responses
		cfg2 := cfg1
		cfg2.Provider = "openai_responses"
		c2, err := llm.NewSemanticClient(cfg2, llm.WithEnvLookup(envLookup))
		if err != nil {
			t.Fatalf("NewSemanticClient openai_responses: %v", err)
		}
		_, u2, err := c2.DeriveEpisodeSummary(ctx, in, nil)
		if err != nil || u2.InputTokens != 200 || u2.OutputTokens != 200 {
			t.Fatalf("openai_responses failed: usage=%+v err=%v", u2, err)
		}

		// 3. anthropic
		cfg3 := cfg1
		cfg3.Provider = "anthropic"
		c3, err := llm.NewSemanticClient(cfg3, llm.WithEnvLookup(envLookup))
		if err != nil {
			t.Fatalf("NewSemanticClient anthropic: %v", err)
		}
		_, u3, err := c3.DeriveEpisodeSummary(ctx, in, nil)
		if err != nil || u3.InputTokens != 100 || u3.OutputTokens != 80 {
			t.Fatalf("anthropic failed: usage=%+v err=%v", u3, err)
		}

		reqs := stub.Requests()
		if len(reqs) != 3 {
			t.Fatalf("expected 3 captured requests, got %d", len(reqs))
		}
		if reqs[0].Path != "/v1/chat/completions" || reqs[0].Header("Authorization") != "Bearer sk-test-token" {
			t.Fatalf("unexpected openai_compatible req: %+v", reqs[0])
		}
		if _, hasTemp := reqs[1].BodyJSON(t)["temperature"]; hasTemp {
			t.Fatal("openai_responses must NOT send temperature")
		}
		if reqs[2].Path != "/v1/messages" || reqs[2].Header("x-api-key") != "sk-test-token" || reqs[2].Header("Authorization") != "" {
			t.Fatalf("unexpected anthropic headers: %+v", reqs[2].Headers)
		}
	})

	t.Run("dual_schema_embedding_and_rerank", func(t *testing.T) {
		t.Parallel()
		vec := make([]float32, 64)
		vec[0] = 0.5
		vec[1] = 0.25

		dyn := testkit.NewDynamicProviderStub(t, func(req testkit.CapturedRequest, _ <-chan struct{}) testkit.StubResponse {
			switch {
			case strings.HasSuffix(req.Path, "/embeddings"):
				return testkit.EmbeddingResponse([][]float32{vec})
			case strings.HasSuffix(req.Path, "/cohere/rerank"):
				return testkit.RerankCohereResponse([]testkit.RerankStubScore{
					{Index: 1, Score: 0.91},
					{Index: 0, Score: 0.42},
				})
			case strings.HasSuffix(req.Path, "/tei/rerank"):
				return testkit.RerankTEIResponse([]testkit.RerankStubScore{
					{Index: 0, Score: 0.88},
					{Index: 1, Score: 0.12},
				})
			default:
				return testkit.FaultResponse(http.StatusNotFound, "")
			}
		})

		embCfg := config.DefaultConfig().Embedding
		embCfg.Enabled = true
		embCfg.BaseURL = mustBaseURL(dyn.BaseURL("/v1"))
		embCfg.Model = "bge-m3"
		embCfg.Dimensions = 64
		embCfg.BatchSize = 8
		embCfg.APIKeyEnv = ""
		embClient, err := llm.NewEmbeddingClient(embCfg)
		if err != nil {
			t.Fatalf("NewEmbeddingClient: %v", err)
		}
		gotVecs, err := embClient.EmbedBatch(ctx, []string{"hello"})
		if err != nil || len(gotVecs) != 1 || gotVecs[0][0] != 0.5 {
			t.Fatalf("EmbedBatch failed: %v err=%v", gotVecs, err)
		}

		cohereCfg := config.DefaultConfig().Rerank
		cohereCfg.Enabled = true
		cohereCfg.BaseURL = mustBaseURL(dyn.BaseURL("/cohere"))
		cohereCfg.Model = "rerank-v3"
		cohereCfg.TopN = 2
		cohereCfg.APIKeyEnv = ""
		cohereClient, err := llm.NewRerankClient(cohereCfg)
		if err != nil {
			t.Fatalf("NewRerankClient cohere: %v", err)
		}
		scores1, err := cohereClient.Rerank(ctx, "q", []string{"a", "b"}, 2)
		if err != nil || len(scores1) != 2 || scores1[0].Index != 1 {
			t.Fatalf("Cohere rerank failed: %+v err=%v", scores1, err)
		}

		teiCfg := cohereCfg
		teiCfg.BaseURL = mustBaseURL(dyn.BaseURL("/tei"))
		teiClient, err := llm.NewRerankClient(teiCfg)
		if err != nil {
			t.Fatalf("NewRerankClient tei: %v", err)
		}
		scores2, err := teiClient.Rerank(ctx, "q", []string{"a", "b"}, 2)
		if err != nil || len(scores2) != 2 || scores2[0].Index != 0 {
			t.Fatalf("TEI rerank failed: %+v err=%v", scores2, err)
		}
	})

	t.Run("faults_401_429_503_redirect_oversize_and_hanging_timeout", func(t *testing.T) {
		t.Parallel()
		clk := testkit.NewFakeClock(time.Time{})

		// 429 with Retry-After=120 trips circuit breaker for >= 120s.
		stub429 := testkit.NewProviderStub(t, testkit.FaultResponse(http.StatusTooManyRequests, "120"))
		cfg := config.DefaultConfig().Llm
		cfg.Provider = "openai_compatible"
		cfg.BaseURL = mustBaseURL(stub429.BaseURL("/v1"))
		cfg.Model = "gpt-5-mini"
		cfg.APIKeyEnv = "TEST_API_KEY"
		cfg.Timeout = mustDur("2s")
		c429, err := llm.NewSemanticClient(cfg, llm.WithEnvLookup(envLookup), llm.WithClock(clk))
		if err != nil {
			t.Fatalf("NewSemanticClient 429: %v", err)
		}
		if _, _, err := c429.DeriveEpisodeSummary(ctx, in, nil); !errors.Is(err, llm.ErrNonSuccess) {
			t.Fatalf("expected ErrNonSuccess on 429, got %v", err)
		}
		if cd := c429.CooldownRemaining(""); cd < 120*time.Second {
			t.Fatalf("expected Retry-After >= 120s cooldown, got %s", cd)
		}

		// 401/402/403/503 + redirect + oversize on a single stub with fresh circuit per case.
		for _, status := range []int{401, 402, 403, 503} {
			st := testkit.NewProviderStub(t, testkit.FaultResponse(status, ""))
			cfgF := cfg
			cfgF.BaseURL = mustBaseURL(st.BaseURL("/v1"))
			cf, err := llm.NewSemanticClient(cfgF, llm.WithEnvLookup(envLookup), llm.WithClock(clk))
			if err != nil {
				t.Fatalf("NewSemanticClient %d: %v", status, err)
			}
			if _, _, err := cf.DeriveEpisodeSummary(ctx, in, nil); !errors.Is(err, llm.ErrNonSuccess) {
				t.Fatalf("status %d: expected ErrNonSuccess, got %v", status, err)
			}
		}

		// 302 redirect must be rejected without following.
		stRedir := testkit.NewProviderStub(t, testkit.RedirectResponse(http.StatusFound, "http://127.0.0.1:1/leak"))
		cfgR := cfg
		cfgR.BaseURL = mustBaseURL(stRedir.BaseURL("/v1"))
		cR, _ := llm.NewSemanticClient(cfgR, llm.WithEnvLookup(envLookup))
		if _, _, err := cR.DeriveEpisodeSummary(ctx, in, nil); !errors.Is(err, llm.ErrNonSuccess) {
			t.Fatalf("expected ErrNonSuccess on 302 redirect, got %v", err)
		}

		// Oversized > 512 KiB response must return ErrResponseOversize.
		stBig := testkit.NewProviderStub(t, testkit.OversizedResponse(600*1024))
		cfgB := cfg
		cfgB.BaseURL = mustBaseURL(stBig.BaseURL("/v1"))
		cB, _ := llm.NewSemanticClient(cfgB, llm.WithEnvLookup(envLookup))
		if _, _, err := cB.DeriveEpisodeSummary(ctx, in, nil); !errors.Is(err, llm.ErrResponseOversize) {
			t.Fatalf("expected ErrResponseOversize, got %v", err)
		}

		// Hanging response must time out cleanly and stub Close must NOT hang.
		stHang := testkit.NewProviderStub(t, testkit.HangingResponse())
		cfgH := cfg
		cfgH.BaseURL = mustBaseURL(stHang.BaseURL("/v1"))
		cH, _ := llm.NewSemanticClient(cfgH, llm.WithEnvLookup(envLookup))
		shortCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
		defer cancel()
		if _, _, err := cH.DeriveEpisodeSummary(shortCtx, in, nil); !errors.Is(err, llm.ErrTimeout) {
			t.Fatalf("expected ErrTimeout on hanging provider, got %v", err)
		}
		stHang.Close()
	})
}

func TestMcpStdioDriverSingleBatchAndBrokenPipe(t *testing.T) {
	t.Parallel()

	env := testkit.NewEnv(t)
	rev1 := "019c0000-0000-7000-8000-000000000001"
	var returnedCount atomic.Int32
	var searchCalls atomic.Int32

	env.StartMockUDS(t, buildinfo.Version, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, reqID model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			if cmd.Kind != ipc.CommandMcpCall || cmd.McpCall == nil {
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected command")
			}
			searchCalls.Add(1)
			objRef := "proc:019c0000-0000-7000-8000-0000000000aa"
			revRef := rev1
			text := `{"title":"Test Procedure: always run go test -race","usage_tracked":true}`
			return ipc.Response{
				Kind: ipc.ResponseMcpResult,
				McpResult: &ipc.McpResultEnvelope{
					SchemaVersion: 1,
					RequestID:     reqID,
					Status:        ipc.McpStatusOk,
					Scope:         "@active",
					Freshness:     "current",
					Completeness:  "complete",
					Items: ipc.McpItems{
						Procedures: []ipc.McpItem{
							{
								Kind:                 "procedure",
								ObjectRef:            &objRef,
								ObjectRevisionRef:    &revRef,
								Text:                 &text,
								ContentTrust:         model.ContentTrustObserved,
								InstructionAuthority: model.InstructionAuthorityNone,
							},
						},
					},
					NextRefs: []string{},
					Warnings: []string{},
				},
			}, nil
		},
		McpReturn: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, _ model.RequestID, revs []model.RevisionID) error {
			if len(revs) != 1 || revs[0].String() != rev1 {
				return model.NewError(model.ErrorInvalidInput, "unexpected revs")
			}
			returnedCount.Add(1)
			return nil
		},
	})

	// 1. Single & 2025-03-26 Batch requests + pure stdout verification.
	drv := testkit.StartMcpStdioDriver(t, env, testkit.McpDriverOptions{})
	initResp, err := drv.Initialize("2025-03-26")
	if err != nil {
		t.Fatalf("Initialize: %v", err)
	}
	if !strings.Contains(string(initResp.Result), `"2025-03-26"`) {
		t.Fatalf("expected negotiated protocol 2025-03-26, got %s", initResp.Result)
	}

	toolsResp, err := drv.ToolsList(2)
	if err != nil || toolsResp.Error != nil || !strings.Contains(string(toolsResp.Result), `"evertrace"`) {
		t.Fatalf("ToolsList unexpected: %+v err=%v", toolsResp, err)
	}

	callResp, err := drv.CallTool(3, model.McpToolInput{
		Action:    model.McpActionSearch,
		Workspace: "@active",
		Input:     "race test",
	})
	if err != nil || callResp.Error != nil || !strings.Contains(string(callResp.Result), "Test Procedure") {
		t.Fatalf("CallTool failed: %+v err=%v", callResp, err)
	}

	// Empty batch `[]` -> single JSON-RPC -32600 error.
	_, emptyBatch, err := drv.CallBatch([]any{})
	if err != nil || len(emptyBatch) != 1 || emptyBatch[0].Error == nil || emptyBatch[0].Error.Code != -32600 {
		t.Fatalf("empty batch unexpected: %+v err=%v", emptyBatch, err)
	}

	// Multi-item batch (ping + tools/call search).
	_, batchResps, err := drv.CallBatch([]any{
		map[string]any{"jsonrpc": "2.0", "id": 10, "method": "ping", "params": map[string]any{}},
		map[string]any{
			"jsonrpc": "2.0",
			"id":      11,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "evertrace",
				"arguments": map[string]any{
					"action":    "search",
					"workspace": "@active",
					"input":     "batch query",
				},
			},
		},
	})
	if err != nil || len(batchResps) != 2 || batchResps[0].Error != nil || batchResps[1].Error != nil {
		t.Fatalf("batch unexpected: %+v err=%v", batchResps, err)
	}

	if err := drv.CloseStdin(); err != nil {
		t.Fatalf("CloseStdin: %v", err)
	}
	if err := drv.Wait(3 * time.Second); err != nil {
		t.Fatalf("expected clean exit on stdin EOF, got %v (stderr=%q)", err, drv.Stderr())
	}
	if drv.Stderr() != "" {
		t.Fatalf("expected empty stderr on clean MCP run, got %q", drv.Stderr())
	}
	if returnedCount.Load() != 2 {
		t.Fatalf("expected 2 post-stdout McpReturned confirmations, got %d", returnedCount.Load())
	}

	// 2. Broken stdout pipe: evertrace-mcp must exit non-zero and emit ZERO McpReturned (T-39).
	beforeReturns := returnedCount.Load()
	beforeSearches := searchCalls.Load()

	drvBroken := testkit.StartMcpStdioDriver(t, env, testkit.McpDriverOptions{})
	if _, err := drvBroken.Initialize("2025-11-25"); err != nil {
		t.Fatalf("broken-pipe Initialize: %v", err)
	}
	if err := drvBroken.BreakStdoutPipe(); err != nil {
		t.Fatalf("BreakStdoutPipe: %v", err)
	}
	// Send a search call whose stdout write/flush will hit EPIPE.
	_ = drvBroken.SendRawLine(`{"jsonrpc":"2.0","id":99,"method":"tools/call","params":{"name":"evertrace","arguments":{"action":"search","workspace":"@active","input":"broken pipe test"}}}`)
	_ = drvBroken.CloseStdin()

	waitErr := drvBroken.Wait(3 * time.Second)
	if waitErr == nil {
		t.Fatal("expected non-zero exit when stdout pipe is broken")
	}
	if searchCalls.Load() <= beforeSearches {
		t.Fatal("expected daemon search handler to have executed before stdout EPIPE")
	}
	if returnedCount.Load() != beforeReturns {
		t.Fatalf("broken stdout pipe MUST emit 0 McpReturned, got %d new returns", returnedCount.Load()-beforeReturns)
	}
}

func TestHookHarnessAndNodePiExtension(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	env := testkit.NewEnv(t)
	env.PublishSnapshot(t, testkit.SnapshotOptions{
		RecoveryGate:               hostwire.RecoveryGateActive,
		RecoveryPreflightTimeoutMs: 1_000,
	})

	boundToken := "@bound:v1:01234567890123456789012345678901"
	var barrierMode atomic.Int32 // 0=Complete, 1=Untrusted(NotAdmitted), 2=Internal

	env.StartMockUDS(t, buildinfo.Version, ipc.Handlers{
		Handle: func(_ context.Context, _ *ipc.ConnContext, _ model.RequestID, cmd ipc.Command) (ipc.Response, error) {
			switch cmd.Kind {
			case ipc.CommandIssueMcpBinding:
				return ipc.Response{
					Kind: ipc.ResponseMcpBindingIssued,
					McpBindingIssued: &ipc.McpBindingIssuedResponse{
						BoundWorkspace: boundToken,
						ExpiresAtUS:    time.Now().Add(time.Minute).UnixMicro(),
					},
				}, nil
			case ipc.CommandRecoveryBarrier:
				switch barrierMode.Load() {
				case 0:
					bundleID := model.NewRecoveryBundleID()
					return ipc.Response{
						Kind: ipc.ResponseRecoveryTerminal,
						RecoveryTerminal: &ipc.RecoveryTerminalResponse{
							RecoveryCaptureRequestID: cmd.RecoveryBarrier.RecoveryCaptureRequestID,
							PendingRevisionID:        cmd.RecoveryBarrier.PendingRevisionID,
							TerminalRevisionID:       model.NewRevisionID(),
							Status:                   ipc.RecoveryRequestComplete,
							RecoveryBundleID:         &bundleID,
							DurableTerminalProven:    true,
						},
					}, nil
				case 1:
					return ipc.Response{}, model.NewError(model.ErrorUntrusted, "not admitted")
				default:
					return ipc.Response{}, model.NewError(model.ErrorInternal, "probe failed")
				}
			case ipc.CommandObserveSessionSource:
				return ipc.Response{
					Kind:                  ipc.ResponseSessionSourceObserved,
					SessionSourceObserved: &ipc.SessionSourceObservedResponse{Changed: true},
				}, nil
			default:
				return ipc.Response{}, model.NewError(model.ErrorInvalidInput, "unexpected hook cmd")
			}
		},
	})

	// 1. Direct compiled `evertrace-hook` Codex MCP binding rewrite + Pi recovery barrier.
	harness := testkit.NewHookHarness(t, env)
	bindOut := harness.InvokeJSON(ctx, map[string]any{
		"agent_id":        "agent-1",
		"cwd":             env.Root,
		"hook_event_name": "PreToolUse",
		"model":           "gpt-5",
		"permission_mode": "default",
		"session_id":      "sess-bind",
		"tool_name":       hwcodex.EvertraceToolName,
		"tool_use_id":     "tu-1",
		"turn_id":         "turn-1",
		"transcript_path": nil,
		"tool_input": map[string]any{
			"action":    "search",
			"workspace": "@active",
			"input":     "needle",
		},
	})
	if bindOut.ExitCode != 0 || bindOut.Stderr != "" || !strings.Contains(bindOut.Stdout, boundToken) {
		t.Fatalf("direct hook binding failed: %+v", bindOut)
	}

	// 2. Real Node.js executing unmodified `evertrace_pi_extension.ts` wired to real Go `evertrace-hook`.
	runner := testkit.NewPiExtensionRunner(t, harness.HookBinary, env.SnapshotPath)
	piCtx := testkit.PiContextSpec{
		Cwd:       env.Root,
		SessionID: "pi-sess-1",
	}

	// 2a. EverTrace MCP tool_call mutates event.input.workspace to @bound:v1:...
	mcpCall := runner.RunToolCall(t, piCtx, hwcodex.EvertraceToolName, "tc-mcp-1", map[string]any{
		"action":    "search",
		"workspace": "@active",
		"input":     "pi query",
	})
	if mcpCall.Blocked {
		t.Fatalf("evertrace MCP tool_call must not block: %+v", mcpCall)
	}
	if gotWS, _ := mcpCall.MutatedInput["workspace"].(string); gotWS != boundToken {
		t.Fatalf("expected Pi extension to rewrite workspace=%q, got %+v", boundToken, mcpCall.MutatedInput)
	}

	// 2b. Active recovery barrier: Complete -> allow, Untrusted (NotAdmitted) -> allow, Internal -> fail-closed block.
	barrierMode.Store(0)
	allowRes := runner.RunToolCall(t, piCtx, "bash", "tc-allow", map[string]any{"command": "git reset --hard"})
	if allowRes.Blocked {
		t.Fatalf("expected Complete recovery barrier to allow, got %+v", allowRes)
	}
	barrierMode.Store(1)
	notAdmittedRes := runner.RunToolCall(t, piCtx, "bash", "tc-untrusted", map[string]any{"command": "git reset --hard"})
	if notAdmittedRes.Blocked {
		t.Fatalf("expected Untrusted(NotAdmitted) to allow, got %+v", notAdmittedRes)
	}
	barrierMode.Store(2)
	denyRes := runner.RunToolCall(t, piCtx, "bash", "tc-deny", map[string]any{"command": "git reset --hard"})
	if !denyRes.Blocked {
		t.Fatalf("expected Internal error to block fail-closed, got %+v", denyRes)
	}

	// 2c. 64 KiB classifier vs 256 KiB transport budget split (T-23) with real Go evertrace-hook & offline daemon.
	offlineEnv := testkit.NewEnv(t)
	offlineEnv.PublishSnapshot(t, testkit.SnapshotOptions{
		RecoveryGate:               hostwire.RecoveryGateActive,
		RecoveryPreflightTimeoutMs: 500,
	})
	offlineRunner := testkit.NewPiExtensionRunner(t, harness.HookBinary, offlineEnv.SnapshotPath)
	offCtx := testkit.PiContextSpec{Cwd: offlineEnv.Root, SessionID: "pi-budget-1"}

	escaped40k := `git reset --hard && printf '` + strings.Repeat(`\`, 40_000) + `'`
	huge270k := "echo " + strings.Repeat("a", 270_000)
	overClassifier70k := "echo " + strings.Repeat("x", 70_000) + " && git reset --hard"

	r1 := offlineRunner.RunToolCall(t, offCtx, "bash", "tc-40k", map[string]any{"command": escaped40k})
	r2 := offlineRunner.RunToolCall(t, offCtx, "bash", "tc-270k", map[string]any{"command": huge270k})
	r3 := offlineRunner.RunToolCall(t, offCtx, "bash", "tc-70k", map[string]any{"command": overClassifier70k})
	if !r1.Blocked {
		t.Fatalf("40k backslash command with offline daemon must block fail-closed: %+v", r1)
	}
	if !r2.Blocked || !strings.Contains(r2.Reason, "exceeds preflight size limit") {
		t.Fatalf(">256KiB command must block at extension limit: %+v", r2)
	}
	if !r3.Blocked || !strings.Contains(r3.Reason, "exceeds classifier budget") {
		t.Fatalf("70KiB (>64KiB classifier) command must block fail-closed: %+v", r3)
	}

	// Disabled mode allows all three.
	offlineEnv.PublishSnapshot(t, testkit.SnapshotOptions{
		RecoveryGate:               hostwire.RecoveryGateDisabled,
		RecoveryPreflightTimeoutMs: 500,
	})
	for _, cmdStr := range []string{escaped40k, huge270k, overClassifier70k} {
		res := offlineRunner.RunToolCall(t, offCtx, "bash", "tc-dis", map[string]any{"command": cmdStr})
		if res.Blocked {
			t.Fatalf("Disabled recovery gate must allow command (len=%d), got %+v", len(cmdStr), res)
		}
	}

	// 2d. Multi-step lazy Turn-1 file creation + silent-exit-0 fail-closed using WriteStubHookScript.
	offlineEnv.PublishSnapshot(t, testkit.SnapshotOptions{
		RecoveryGate:               hostwire.RecoveryGateActive,
		RecoveryPreflightTimeoutMs: 500,
	})
	logFile := filepath.Join(offlineEnv.Root, "events.log")
	logStub := testkit.WriteStubHookScript(t, offlineEnv.Root, "log-hook.sh",
		fmt.Sprintf("#!/bin/sh\ncat >> %q\nprintf '\\n' >> %q\nexit 0\n", logFile, logFile))
	lazyRunner := testkit.NewPiExtensionRunner(t, logStub, offlineEnv.SnapshotPath)
	lazyFile := filepath.Join(offlineEnv.Root, "2026-10-18T12-34-56-789Z_lazy01.jsonl")
	runRes := lazyRunner.Run(t, testkit.PiContextSpec{
		Cwd:         offlineEnv.Root,
		SessionID:   "lazy01",
		SessionFile: lazyFile,
	}, []testkit.PiEventStep{
		{Event: "session_start", Payload: map[string]any{"reason": "startup"}},
		{Event: "message_start"},
		{Event: "create_file", FilePath: lazyFile, FileContent: `{"type":"session","version":3}` + "\n"},
		{Event: "message_start"},
		{Event: "message_start"},
		{Event: "tool_call", Payload: map[string]any{"toolName": "read", "toolCallId": "tc-ro", "input": map[string]any{"path": "a.go"}}},
		{Event: "tool_call", Payload: map[string]any{"toolName": "deploy_patch", "toolCallId": "tc-cust", "input": map[string]any{"path": "a.go"}}},
	})
	if len(runRes.Steps) != 7 {
		t.Fatalf("expected 7 step outcomes, got %d", len(runRes.Steps))
	}
	// Read-only tool allowed without invoking hook; custom tool blocked because silent exit-0 omitted allow JSON.
	if string(runRes.Steps[5].Result) != "null" {
		t.Fatalf("expected read tool allowed, got %s", runRes.Steps[5].Result)
	}
	if !strings.Contains(string(runRes.Steps[6].Result), `"block":true`) {
		t.Fatalf("expected silent exit-0 hook to block custom tool fail-closed, got %s", runRes.Steps[6].Result)
	}
	loggedBytes, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read logFile: %v", err)
	}
	logged := string(loggedBytes)
	if strings.Count(logged, `"hook_event_name":"SessionStart"`) != 2 {
		t.Fatalf("expected initial SessionStart + 1 early message_start confirmation, got:\n%s", logged)
	}
}

func TestCanaryScannerZeroLeakAndDetection(t *testing.T) {
	t.Parallel()

	secretA := "CANARY_SUPER_SECRET_TOKEN_9f8e7d6c5b4a"
	secretB := "sk-live-canary-1234567890abcdef"
	scanner := testkit.NewCanaryScanner(secretA, secretB)

	dir := testkit.TempDir(t)
	testkit.WriteFile600(t, filepath.Join(dir, "clean.log"), []byte("nothing secret here [REDACTED]\n"))
	scanner.AssertNoLeaksInDir(t, dir)
	scanner.AssertNoLeaksInStrings(t, map[string]string{
		"stdout": "clean output",
		"stderr": "",
	})

	// Place secretA spanning the exact 64 KiB streaming read chunk boundary!
	chunkBoundaryPayload := append(bytes.Repeat([]byte("A"), 64*1024-8), []byte(secretA)...)
	chunkBoundaryPayload = append(chunkBoundaryPayload, bytes.Repeat([]byte("B"), 8192)...)
	leakedFile := filepath.Join(dir, "sub", "large.bin")
	testkit.WriteFile600(t, leakedFile, chunkBoundaryPayload)

	// Place secretB in a filename (T-23).
	badNameFile := filepath.Join(dir, "sub", "prefix-"+secretB+".txt")
	testkit.WriteFile600(t, badNameFile, []byte("clean body"))

	// Seed file excluded explicitly.
	seedDir := filepath.Join(dir, "fixtures")
	testkit.WriteFile600(t, filepath.Join(seedDir, "input.jsonl"), []byte(secretA+"\n"))

	leaks, err := scanner.ScanDir(dir, seedDir)
	if err != nil {
		t.Fatalf("ScanDir: %v", err)
	}
	if len(leaks) != 2 {
		t.Fatalf("expected exactly 2 leaks (chunk-boundary content + filename, excluding seedDir), got %d: %+v", len(leaks), leaks)
	}
	var sawContent, sawName bool
	for _, lk := range leaks {
		switch lk.Kind {
		case "file_content":
			if lk.Source == leakedFile && lk.Offset == 64*1024-8 && lk.Canary == secretA {
				sawContent = true
			}
		case "file_name":
			if lk.Source == badNameFile && lk.Canary == secretB {
				sawName = true
			}
		}
	}
	if !sawContent || !sawName {
		t.Fatalf("missing expected leak kinds: sawContent=%v sawName=%v leaks=%+v", sawContent, sawName, leaks)
	}

	if bufLeaks := scanner.ScanString("err_msg", "failed with "+secretB); len(bufLeaks) != 1 {
		t.Fatalf("expected 1 string leak, got %+v", bufLeaks)
	}
}

// Verify FakeClock satisfies llm.Clock and advances deterministically under concurrency.
func TestFakeClockDeterminism(t *testing.T) {
	t.Parallel()
	var _ llm.Clock = (*testkit.FakeClock)(nil)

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
