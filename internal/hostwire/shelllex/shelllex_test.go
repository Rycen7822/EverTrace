package shelllex_test

import (
	"slices"
	"strings"
	"testing"

	"evertrace/internal/hostwire/codex"
	"evertrace/internal/hostwire/shelllex"
)

func tracked(p string) codex.ProtectedPath {
	return codex.ProtectedPath{Path: p, Kind: codex.ProtectedTracked}
}

func classify(cmd string, protected ...codex.ProtectedPath) codex.DestructiveClassification {
	return shelllex.ClassifyBashCommand(shelllex.BashCommandInput{
		Command:            cmd,
		Cwd:                "/repo",
		WorktreeRoot:       "/repo",
		KnownWorktreeRoots: []string{"/repo", "/wt-other"},
		ProtectedPaths:     protected,
	})
}

func TestBashChainsStaticCDAndRecursiveRM(t *testing.T) {
	if res := classify("git reset --hard"); res.DetectionStatus != codex.DetectionMatched || res.DestructiveClass != codex.ClassGitResetHard {
		t.Fatalf("git reset --hard = %+v", res)
	}
	if res := classify("cd sub && git reset --hard"); res.DetectionStatus != codex.DetectionMatched || res.DestructiveClass != codex.ClassGitResetHard {
		t.Fatalf("cd sub && git reset --hard = %+v", res)
	}
	if res := classify("cd sub && cd .. && rm a.rs", tracked("/repo/a.rs")); res.DetectionStatus != codex.DetectionMatched || !slices.Equal(res.TargetPaths, []string{"/repo/a.rs"}) {
		t.Fatalf("cd back rm = %+v", res)
	}

	// Recursive rm must match subtree without matching sibling prefix `/repo/src2`.
	rmRF := classify(
		"rm -rf src && cargo test",
		tracked("/repo/src/lib.rs"),
		tracked("/repo/src/main.rs"),
		tracked("/repo/src2/keep.rs"),
	)
	if rmRF.DetectionStatus != codex.DetectionMatched ||
		rmRF.DestructiveClass != codex.ClassTrackedFileRemove ||
		!slices.Equal(rmRF.TargetPaths, []string{"/repo/src/lib.rs", "/repo/src/main.rs"}) {
		t.Fatalf("rm -rf src = %+v", rmRF)
	}

	rmSemi := classify("rm 'foo bar.rs'; cargo test", tracked("/repo/foo bar.rs"))
	if rmSemi.DetectionStatus != codex.DetectionMatched || !slices.Equal(rmSemi.TargetPaths, []string{"/repo/foo bar.rs"}) {
		t.Fatalf("rm semicolon = %+v", rmSemi)
	}

	benign := classify("cd sub && cargo test")
	if benign.DetectionStatus != codex.DetectionUnsupported {
		t.Fatalf("benign = %+v", benign)
	}
}

func TestTrailingPipePreservationAndComplexShell(t *testing.T) {
	// Trailing complex shell / pipe after an already-matched destructive segment MUST preserve the match!
	tp := classify("git reset --hard && cargo test 2>&1 | tail -n 20")
	if tp.DetectionStatus != codex.DetectionMatched || tp.DestructiveClass != codex.ClassGitResetHard {
		t.Fatalf("trailing pipe = %+v, want Matched(GitResetHard)", tp)
	}
	tv := classify("rm -rf src && echo $STATUS", tracked("/repo/src/lib.rs"))
	if tv.DetectionStatus != codex.DetectionMatched || !slices.Equal(tv.TargetPaths, []string{"/repo/src/lib.rs"}) {
		t.Fatalf("trailing var = %+v", tv)
	}

	// Leading complex shell or `||` or dynamic `cd` MUST remain Unknown.
	for _, cmd := range []string{
		"echo $STATUS && git reset --hard",
		"false || git reset --hard",
		"git status | rm a.rs",
		"rm -rf $TARGET",
		`rm -rf "$TARGET"`,
		"rm -rf $(echo dist)",
		"rm -rf `echo dist`",
		"rm a.rs > /tmp/out",
		"rm a.rs < /dev/null",
		"git reset --hard &",
		"(git reset --hard)",
		"rm -rf *.rs",
		"FOO=bar git reset --hard",
		"git reset --hard\ncargo test",
		"cd - && git reset --hard",
		"cd ~ && rm a.rs",
		"cd && rm a.rs",
		"rm -rf ~/file",
		"eval 'git reset --hard'",
		"rm 'unclosed",
	} {
		res := classify(cmd, tracked("/repo/a.rs"))
		if res.DetectionStatus != codex.DetectionUnknown {
			t.Errorf("expected Unknown for %q, got %+v", cmd, res)
		}
	}
}

func TestMultiSegmentMergeAndClassifier64KiBCap(t *testing.T) {
	multi := classify(
		"rm a.rs && rm b.rs && git clean -fdx",
		tracked("/repo/a.rs"),
		tracked("/repo/b.rs"),
	)
	if multi.DetectionStatus != codex.DetectionMatched ||
		multi.DestructiveClass != codex.ClassGitClean ||
		multi.UntrackedCaptureScope != codex.ScopeStandardAndIgnored ||
		!slices.Equal(multi.TargetPaths, []string{"/repo/a.rs", "/repo/b.rs"}) {
		t.Fatalf("multi merge = %+v", multi)
	}

	unionScope := classify("git clean -fd && git clean -fX")
	if unionScope.DetectionStatus != codex.DetectionMatched ||
		unionScope.UntrackedCaptureScope != codex.ScopeStandardAndIgnored {
		t.Fatalf("clean scope union = %+v", unionScope)
	}

	crossWT := classify("git worktree remove /wt-other && git reset --hard")
	if crossWT.DetectionStatus != codex.DetectionUnknown || crossWT.ReasonCode != "cross_worktree_ambiguity" {
		t.Fatalf("cross worktree = %+v", crossWT)
	}

	// Exact 64 KiB cap boundary.
	atLimit := strings.Repeat("a", shelllex.MaxCommandBytes)
	if shelllex.CheckCommandBudget(atLimit) != shelllex.BashInputClassifiable {
		t.Fatal("64 KiB exact should be Classifiable")
	}
	overLimit := strings.Repeat("a", shelllex.MaxCommandBytes+1)
	if shelllex.CheckCommandBudget(overLimit) != shelllex.BashInputExceedsClassifierBudget {
		t.Fatal("64 KiB + 1 must be ExceedsClassifierBudget")
	}
	resOver := classify(overLimit)
	if resOver.DetectionStatus != codex.DetectionUnknown || resOver.ReasonCode != "command_too_large" {
		t.Fatalf("overLimit classify = %+v, want Unknown(command_too_large)", resOver)
	}
}

func TestProbeVsNotAdmittedVsMatchedWorktreeResolution(t *testing.T) {
	activeRoots := []string{"/repoA", "/repoB", "/repoC"}

	// Single tracked worktree target -> Matched.
	dec := shelllex.ResolveShellChainWorktree(
		"cd /repoC && git worktree remove --force /repoB",
		"/repoA",
		"/repoA",
		activeRoots,
		nil,
	)
	if dec.Outcome != shelllex.OutcomeMatched || dec.WorktreeRoot != "/repoB" || !dec.MatchedTargets {
		t.Fatalf("single tracked target = %+v, want Matched(/repoB)", dec)
	}

	// Untracked benign workspace with no tracked targets -> NotAdmitted.
	notAdm := shelllex.ResolveShellChainWorktree(
		"rm /tmp/scratch.txt",
		"/tmp",
		"/tmp",
		activeRoots,
		nil,
	)
	if notAdm.Outcome != shelllex.OutcomeNotAdmitted {
		t.Fatalf("untracked workspace = %+v, want NotAdmitted", notAdm)
	}

	// Multi-worktree targets -> Probe (fail closed).
	multiWT := shelllex.ResolveShellChainWorktree(
		"cd /repoA && git reset --hard && cd /repoB && git reset --hard",
		"/repoA",
		"/repoA",
		activeRoots,
		nil,
	)
	if multiWT.Outcome != shelllex.OutcomeProbe {
		t.Fatalf("multi-worktree = %+v, want Probe", multiWT)
	}

	// Tracked envelope cwd with uncovered external target -> Probe (fail closed).
	uncoveredFromTracked := shelllex.ResolveShellChainWorktree(
		"rm /tmp/outside.txt",
		"/repoA",
		"/repoA",
		activeRoots,
		nil,
	)
	if uncoveredFromTracked.Outcome != shelllex.OutcomeProbe {
		t.Fatalf("tracked cwd + uncovered target = %+v, want Probe", uncoveredFromTracked)
	}

	// Untracked envelope cwd with overridden effectiveCwd + uncovered target -> Probe.
	overriddenCwd := shelllex.ResolveShellChainWorktree(
		"rm /tmp/other/a.txt",
		"/tmp/env",
		"/tmp/other",
		activeRoots,
		nil,
	)
	if overriddenCwd.Outcome != shelllex.OutcomeProbe {
		t.Fatalf("overridden cwd + uncovered target = %+v, want Probe", overriddenCwd)
	}
}
