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

func TestRemoveEndOfOptionsCombinedFlagsAndEmptySemicolonSegments(t *testing.T) {
	// BUG-027: `--` terminates rm options so dash-prefixed filenames are classified as targets.
	for _, tc := range []struct {
		cmd        string
		targetPath string
	}{
		{"rm -- -f", "/repo/-f"},
		{"rm -- -secret.txt", "/repo/-secret.txt"},
		{"rm -fd -- -secret.txt", "/repo/-secret.txt"},
	} {
		res := classify(tc.cmd, tracked(tc.targetPath))
		if res.DetectionStatus != codex.DetectionMatched ||
			res.DestructiveClass != codex.ClassTrackedFileRemove ||
			!slices.Equal(res.TargetPaths, []string{tc.targetPath}) {
			t.Errorf("ClassifyBashCommand(%q) = %+v, want Matched([%s])", tc.cmd, res, tc.targetPath)
		}
		pre := shelllex.ClassifyBashPretoolCommand("fp", tc.cmd, "/repo", true, "/repo")
		if pre.DetectionStatus != codex.DetectionMatched ||
			pre.DestructiveClass != codex.ClassTrackedFileRemove ||
			!slices.Equal(pre.TargetPaths, []string{tc.targetPath}) {
			t.Errorf("ClassifyBashPretoolCommand(%q) = %+v, want Matched([%s])", tc.cmd, pre, tc.targetPath)
		}
	}

	// BUG-033: Combined short flags without -r (and -v/--verbose) match non-recursive tracked file removal.
	for _, cmd := range []string{
		"rm -fd a.txt",
		"rm -df a.txt",
		"rm -fv a.txt",
		"rm -vf a.txt",
		"rm -fdv a.txt",
		"rm --verbose a.txt",
	} {
		res := classify(cmd, tracked("/repo/a.txt"))
		if res.DetectionStatus != codex.DetectionMatched ||
			res.DestructiveClass != codex.ClassTrackedFileRemove ||
			!slices.Equal(res.TargetPaths, []string{"/repo/a.txt"}) {
			t.Errorf("ClassifyBashCommand(%q) = %+v, want Matched([/repo/a.txt])", cmd, res)
		}
	}
	rmRFV := classify("rm -rfv src", tracked("/repo/src/lib.rs"))
	if rmRFV.DetectionStatus != codex.DetectionMatched ||
		rmRFV.DestructiveClass != codex.ClassTrackedFileRemove ||
		!slices.Equal(rmRFV.TargetPaths, []string{"/repo/src/lib.rs"}) {
		t.Fatalf("rm -rfv src = %+v, want Matched([/repo/src/lib.rs])", rmRFV)
	}
	if badOpt := classify("rm -z a.txt", tracked("/repo/a.txt")); badOpt.DetectionStatus != codex.DetectionUnsupported ||
		badOpt.ReasonCode != "unsupported_remove_options" {
		t.Fatalf("rm -z a.txt = %+v, want Unsupported(unsupported_remove_options)", badOpt)
	}

	// BUG-035: Whitespace-separated empty semicolon segments `; ;` must emit SegmentComplexShell.
	for _, cmd := range []string{
		"echo a ; ; git reset --hard",
		"echo a ;\t; git reset --hard",
		"echo a ; ;",
		"; echo a",
		";",
	} {
		segs := shelllex.SplitBashChain(cmd, "/repo")
		hasComplex := slices.ContainsFunc(segs, func(s shelllex.Segment) bool {
			return s.Kind == shelllex.SegmentComplexShell && s.Reason == "complex_shell"
		})
		if !hasComplex {
			t.Errorf("SplitBashChain(%q) = %+v, want SegmentComplexShell(complex_shell)", cmd, segs)
		}
		res := classify(cmd)
		if res.DetectionStatus != codex.DetectionUnknown || res.ReasonCode != "complex_shell" {
			t.Errorf("ClassifyBashCommand(%q) = %+v, want Unknown(complex_shell)", cmd, res)
		}
	}

	// Valid single trailing semicolon still parses cleanly without emitting SegmentComplexShell.
	for _, cmd := range []string{"echo a;", "echo a ; "} {
		segs := shelllex.SplitBashChain(cmd, "/repo")
		if len(segs) != 1 || segs[0].Kind != shelllex.SegmentCommand || segs[0].Program != "echo" {
			t.Errorf("SplitBashChain(%q) = %+v, want single echo SegmentCommand", cmd, segs)
		}
	}
	if res := classify("rm a.rs ; ", tracked("/repo/a.rs")); res.DetectionStatus != codex.DetectionMatched {
		t.Fatalf("rm a.rs ; = %+v, want Matched", res)
	}
}

func TestMixedRemoveTargetsAndDestructiveGitAliasesAndPathspecs(t *testing.T) {
	// R2-BUG-004: non-recursive rm mixing tracked and untracked/nonexistent targets
	// must match protected files just like rm -rf.
	rmPlain := classify("rm a.txt untracked.tmp", tracked("/repo/a.txt"))
	rmRF := classify("rm -rf a.txt untracked.tmp", tracked("/repo/a.txt"))
	if rmPlain.DetectionStatus != codex.DetectionMatched ||
		rmPlain.DestructiveClass != codex.ClassTrackedFileRemove ||
		!slices.Equal(rmPlain.TargetPaths, []string{"/repo/a.txt"}) {
		t.Fatalf("rm mixed = %+v, want Matched([/repo/a.txt])", rmPlain)
	}
	if rmRF.DetectionStatus != codex.DetectionMatched || !slices.Equal(rmRF.TargetPaths, rmPlain.TargetPaths) {
		t.Fatalf("rm -rf mixed = %+v, want parity with rm mixed (%+v)", rmRF, rmPlain)
	}
	rmForce := classify("rm -f a.txt nonexistent.tmp", tracked("/repo/a.txt"))
	if rmForce.DetectionStatus != codex.DetectionMatched || !slices.Equal(rmForce.TargetPaths, []string{"/repo/a.txt"}) {
		t.Fatalf("rm -f mixed = %+v, want Matched([/repo/a.txt])", rmForce)
	}
	rmOnlyUntracked := classify("rm untracked_only.tmp", tracked("/repo/a.txt"))
	if rmOnlyUntracked.DetectionStatus != codex.DetectionUnsupported ||
		rmOnlyUntracked.ReasonCode != "file_not_in_supported_recovery_set" {
		t.Fatalf("rm untracked_only.tmp = %+v, want Unsupported(file_not_in_supported_recovery_set)", rmOnlyUntracked)
	}
	rmMixedOutside := classify("rm a.txt /outside/file", tracked("/repo/a.txt"))
	if rmMixedOutside.DetectionStatus != codex.DetectionUnknown ||
		rmMixedOutside.ReasonCode != "target_outside_worktree" {
		t.Fatalf("rm mixed outside = %+v, want Unknown(target_outside_worktree)", rmMixedOutside)
	}

	// R2-BUG-005: destructive git flag aliases, worktree remove -ff/--, and clean pathspecs.
	for _, tc := range []struct {
		cmd       string
		wantClass codex.DestructiveClass
		wantWT    string
	}{
		{"git switch -f main", codex.ClassGitSwitchDiscardChanges, "/repo"},
		{"git switch --force main", codex.ClassGitSwitchDiscardChanges, "/repo"},
		{"git checkout -qf main", codex.ClassGitCheckoutForce, "/repo"},
		{"git worktree remove -ff /wt-other", codex.ClassGitWorktreeRemove, "/wt-other"},
		{"git worktree remove -- /wt-other", codex.ClassGitWorktreeRemove, "/wt-other"},
		{"git worktree remove -ff -- /wt-other", codex.ClassGitWorktreeRemove, "/wt-other"},
		{"git clean -fd .", codex.ClassGitClean, "/repo"},
		{"git clean -fd src/", codex.ClassGitClean, "/repo"},
		{"git clean -fd -- .", codex.ClassGitClean, "/repo"},
	} {
		res := classify(tc.cmd)
		if res.DetectionStatus != codex.DetectionMatched ||
			res.DestructiveClass != tc.wantClass ||
			res.TargetWorktree != tc.wantWT {
			t.Errorf("ClassifyBashCommand(%q) = %+v, want Matched(%s, %s)", tc.cmd, res, tc.wantClass, tc.wantWT)
		}
		pre := shelllex.ClassifyBashPretoolCommand("fp", tc.cmd, "/repo", true, "/repo")
		if pre.DetectionStatus != codex.DetectionMatched || pre.DestructiveClass != tc.wantClass {
			t.Errorf("ClassifyBashPretoolCommand(%q) = %+v, want Matched(%s)", tc.cmd, pre, tc.wantClass)
		}
	}

	// Pretool & worktree resolution handle dash-prefixed worktree after -- and -ff.
	dashPre := shelllex.ClassifyBashPretoolCommand("fp", "git worktree remove -ff -- -wt", "/repo", true, "/repo")
	if dashPre.DetectionStatus != codex.DetectionMatched ||
		dashPre.DestructiveClass != codex.ClassGitWorktreeRemove ||
		dashPre.TargetWorktree != "/repo/-wt" {
		t.Fatalf("worktree remove -ff -- -wt pretool = %+v, want Matched(/repo/-wt)", dashPre)
	}
	for _, cmd := range []string{
		"git worktree remove -ff /repoB",
		"git worktree remove -- /repoB",
		"git worktree remove -ff -- /repoB",
	} {
		dec := shelllex.ResolveShellChainWorktree(cmd, "/repoA", "/repoA", []string{"/repoA", "/repoB"}, nil)
		if dec.Outcome != shelllex.OutcomeMatched || dec.WorktreeRoot != "/repoB" || !dec.MatchedTargets {
			t.Errorf("ResolveShellChainWorktree(%q) = %+v, want Matched(/repoB)", cmd, dec)
		}
	}
	dashDec := shelllex.ResolveShellChainWorktree(
		"git worktree remove -- -wt",
		"/repoA",
		"/repoA",
		[]string{"/repoA", "/repoA/-wt"},
		nil,
	)
	if dashDec.Outcome != shelllex.OutcomeMatched || dashDec.WorktreeRoot != "/repoA/-wt" || !dashDec.MatchedTargets {
		t.Fatalf("ResolveShellChainWorktree(dash worktree) = %+v, want Matched(/repoA/-wt)", dashDec)
	}

	// Safe non-destructive git controls remain Unsupported.
	for _, cmd := range []string{
		"git switch main",
		"git checkout main",
		"git clean -n -fd .",
		"git clean -fd . -n",
		"git clean --dry-run -fd .",
	} {
		res := classify(cmd)
		if res.DetectionStatus != codex.DetectionUnsupported {
			t.Errorf("ClassifyBashCommand(%q) = %+v, want Unsupported", cmd, res)
		}
	}
}

func TestBuiltinAndAbsoluteExecWrapperComplexShellAndCWDInvalidation(t *testing.T) {
	// R2-BUG-013: absolute/bare exec wrappers, execution builtins, and CWD-mutating
	// builtins must emit SegmentComplexShell / Unknown(complex_shell) and invalidate CWD.
	for _, cmd := range []string{
		"/usr/bin/env git reset --hard",
		"/usr/bin/sudo git reset --hard",
		"/usr/bin/xargs rm",
		"/usr/bin/nohup git reset --hard",
		"/usr/bin/timeout 10 git reset --hard",
		"/usr/bin/nice -n 10 git reset --hard",
		"/usr/bin/ionice -c3 git reset --hard",
		"/usr/bin/stdbuf -o0 git reset --hard",
		"/usr/bin/time git reset --hard",
		"command git reset --hard",
		"builtin cd /wt-other && git reset --hard",
		"command cd /wt-other && git reset --hard",
		"pushd /wt-other && git reset --hard",
		"popd && git reset --hard",
		"nohup git reset --hard",
		"timeout 10 git reset --hard",
		"nice git reset --hard",
		"ionice -c3 git reset --hard",
		"stdbuf -o0 git reset --hard",
		"time git reset --hard",
		"source ./env.sh && git reset --hard",
		". ./env.sh && git reset --hard",
	} {
		res := classify(cmd, tracked("/repo/a.txt"))
		if res.DetectionStatus != codex.DetectionUnknown || res.ReasonCode != "complex_shell" {
			t.Errorf("ClassifyBashCommand(%q) = %+v, want Unknown(complex_shell)", cmd, res)
		}
		pre := shelllex.ClassifyBashPretoolCommand("fp", cmd, "/repo", true, "/repo")
		if pre.DetectionStatus != codex.DetectionUnknown || pre.ReasonCode != "complex_shell" {
			t.Errorf("ClassifyBashPretoolCommand(%q) = %+v, want Unknown(complex_shell)", cmd, pre)
		}
	}

	// CWD-mutating builtins must NOT mis-attribute subsequent destructive segments to /repo.
	for _, cmd := range []string{
		"command cd /wt-other && git reset --hard",
		"builtin cd /wt-other && git reset --hard",
		"pushd /wt-other && git reset --hard",
		"popd && git reset --hard",
		"command cd /wt-other && rm a.txt",
	} {
		if targets := shelllex.ExtractMatchedSegmentTargets(cmd, "/repo", []string{"/repo", "/wt-other"}); len(targets) != 0 {
			t.Errorf("ExtractMatchedSegmentTargets(%q) = %v, want empty (unknown CWD)", cmd, targets)
		}
	}

	// Safe controls: normal scripts (including ./path) and static cd remain unaffected.
	for _, cmd := range []string{
		"./scripts/build.sh",
		"cargo test",
		"echo hello",
	} {
		res := classify(cmd)
		if res.DetectionStatus != codex.DetectionUnsupported {
			t.Errorf("ClassifyBashCommand(%q) = %+v, want Unsupported", cmd, res)
		}
	}
}

func TestComplexShellAndUnknownRMTargetExtractionAndWorktreeResolution(t *testing.T) {
	// R3-BUG-001: SplitBashChain preserves pre-segment EffectiveCwd & CwdKnown on
	// SegmentComplexShell after static cd, while invalidating CWD for later segments.
	segs := shelllex.SplitBashChain("cd /admitted-repo && env git reset --hard && rm a.txt", "/tmp")
	if len(segs) != 2 ||
		segs[0].Kind != shelllex.SegmentComplexShell ||
		!segs[0].CwdKnown || segs[0].EffectiveCwd != "/admitted-repo" ||
		segs[1].Kind != shelllex.SegmentCommand || segs[1].CwdKnown {
		t.Fatalf("SplitBashChain complex+trailing = %+v", segs)
	}

	// Repro 1: Unadmitted /tmp cwd targeting /admitted-repo via complex shell or non-strict rm.
	admittedOnly := []string{"/admitted-repo"}
	for _, cmd := range []string{
		"cd /admitted-repo && env git reset --hard",
		"cd /admitted-repo && rm -rf *.go",
		"cd /admitted-repo && git reset --hard | cat",
		"cd /admitted-repo && (git reset --hard)",
		"cd /admitted-repo && FOO=1 git reset --hard",
		"rm /admitted-repo/sub/../a.txt",
		"unlink /admitted-repo/sub/../a.txt",
		"rmdir /admitted-repo/sub/../dir",
		"rm -rf /admitted-repo/sub/../dir",
		"mv /admitted-repo/a.txt /admitted-repo/b.txt",
		"git -C /admitted-repo reset --hard",
	} {
		targets := shelllex.ExtractMatchedSegmentTargets(cmd, "/tmp", admittedOnly)
		if len(targets) == 0 {
			t.Errorf("ExtractMatchedSegmentTargets(%q, /tmp) = empty, want /admitted-repo target", cmd)
		}
		for _, target := range targets {
			if !codex.PathHasPrefix(target, "/admitted-repo") {
				t.Errorf("ExtractMatchedSegmentTargets(%q, /tmp) emitted %q outside /admitted-repo", cmd, target)
			}
		}
		dec := shelllex.ResolveShellChainWorktree(cmd, "/tmp", "/tmp", admittedOnly, nil)
		if dec.Outcome != shelllex.OutcomeMatched || dec.WorktreeRoot != "/admitted-repo" || !dec.MatchedTargets {
			t.Errorf("Repro1 ResolveShellChainWorktree(%q) = %+v, want Matched(/admitted-repo)", cmd, dec)
		}
	}

	// Repro 2: Admitted /repoA cwd targeting /repoB must resolve /repoB (NEVER /repoA).
	twoRepos := []string{"/repoA", "/repoB"}
	for _, cmd := range []string{
		"cd /repoB && env git reset --hard",
		"cd /repoB && rm -rf *.go",
		"cd /repoB && git reset --hard | cat",
		"cd /repoB && (git reset --hard)",
		"cd /repoB && FOO=1 git reset --hard",
		"rm /repoB/sub/../a.txt",
		"unlink /repoB/sub/../a.txt",
		"rmdir /repoB/sub/../dir",
		"rm -rf /repoB/sub/../dir",
		"mv /repoB/a.txt /repoB/b.txt",
		"git -C /repoB reset --hard",
	} {
		dec := shelllex.ResolveShellChainWorktree(cmd, "/repoA", "/repoA", twoRepos, nil)
		if dec.Outcome != shelllex.OutcomeMatched || dec.WorktreeRoot != "/repoB" || !dec.MatchedTargets {
			t.Errorf("Repro2 ResolveShellChainWorktree(%q) = %+v, want Matched(/repoB)", cmd, dec)
		}
	}

	// Multi-worktree and mixed tracked/untracked chains must fail closed to OutcomeProbe.
	for _, tc := range []struct {
		cmd   string
		cwd   string
		roots []string
	}{
		{"rm /repoA/x && cd /repoB && rm y", "/repoA", twoRepos},
		{"rm /repoA/x && cd /repoB && env git reset --hard", "/repoA", twoRepos},
		{"rm /repoA/x && rm /repoB/sub/../y", "/repoA", twoRepos},
		{"rm /tmp/x && cd /admitted-repo && env git reset --hard", "/tmp", admittedOnly},
		{"mv /admitted-repo/a.txt /tmp/b.txt", "/tmp", admittedOnly},
	} {
		dec := shelllex.ResolveShellChainWorktree(tc.cmd, tc.cwd, tc.cwd, tc.roots, nil)
		if dec.Outcome != shelllex.OutcomeProbe {
			t.Errorf("multi/mixed ResolveShellChainWorktree(%q, %s) = %+v, want Probe", tc.cmd, tc.cwd, dec)
		}
	}

	// Symlink parent immediately before `..` must fail closed to OutcomeProbe via canonicalize.
	symDec := shelllex.ResolveShellChainWorktree(
		"rm /tmp/link_to_sub/../a.txt",
		"/tmp",
		"/tmp",
		admittedOnly,
		func(p string) (string, bool) {
			if p == "/tmp/link_to_sub" {
				return "/admitted-repo/sub", true
			}
			return p, true
		},
	)
	if symDec.Outcome != shelllex.OutcomeProbe {
		t.Fatalf("symlink parent before .. = %+v, want Probe", symDec)
	}

	// Unknown-CWD segments (pushd/popd/command cd/builtin cd/cd -/env -C/multiline) fail closed to Probe.
	for _, tc := range []struct {
		cmd   string
		cwd   string
		roots []string
	}{
		{"pushd /admitted-repo && rm a.txt", "/tmp", admittedOnly},
		{"command cd /admitted-repo && git reset --hard", "/tmp", admittedOnly},
		{"builtin cd /admitted-repo && rm a.txt", "/tmp", admittedOnly},
		{"popd && git reset --hard", "/tmp", admittedOnly},
		{"cd - && git reset --hard", "/tmp", admittedOnly},
		{"env -C /admitted-repo git reset --hard", "/tmp", admittedOnly},
		{"echo hi\ncd /admitted-repo\ngit reset --hard", "/tmp", admittedOnly},
		{"pushd /repoB && rm a.txt", "/repoA", twoRepos},
		{"pushd /repoB && git reset --hard", "/repoA", twoRepos},
		{"cd /repoA && git reset --hard && pushd /repoB && rm a.txt", "/repoA", twoRepos},
	} {
		dec := shelllex.ResolveShellChainWorktree(tc.cmd, tc.cwd, tc.cwd, tc.roots, nil)
		if dec.Outcome != shelllex.OutcomeProbe {
			t.Errorf("unknown-CWD ResolveShellChainWorktree(%q, %s) = %+v, want Probe", tc.cmd, tc.cwd, dec)
		}
	}

	// Benign controls retain existing NotAdmitted (untracked) / Matched-fallback (tracked) behavior.
	for _, cmd := range []string{
		"ls",
		"echo hello",
		"cd /admitted-repo && ls",
		"cd /admitted-repo && echo hello",
		"git -C /admitted-repo status",
		"rm /tmp/sub/../scratch.txt",
		"mv /tmp/a.txt /tmp/b.txt",
		"ls -la | grep foo",
	} {
		dec := shelllex.ResolveShellChainWorktree(cmd, "/tmp", "/tmp", admittedOnly, nil)
		if dec.Outcome != shelllex.OutcomeNotAdmitted {
			t.Errorf("benign /tmp ResolveShellChainWorktree(%q) = %+v, want NotAdmitted", cmd, dec)
		}
	}
	for _, cmd := range []string{"ls", "echo hello", "git status"} {
		dec := shelllex.ResolveShellChainWorktree(cmd, "/repoA", "/repoA", twoRepos, nil)
		if dec.Outcome != shelllex.OutcomeMatched || dec.WorktreeRoot != "/repoA" || dec.MatchedTargets {
			t.Errorf("benign /repoA ResolveShellChainWorktree(%q) = %+v, want Matched(/repoA, MatchedTargets=false)", cmd, dec)
		}
	}
}
