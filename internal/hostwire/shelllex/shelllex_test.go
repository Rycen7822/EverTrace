package shelllex_test

import (
	"slices"
	"strings"
	"testing"

	"evertrace/internal/hostwire"
	"evertrace/internal/hostwire/shelllex"
)

func tracked(p string) hostwire.ProtectedPath {
	return hostwire.ProtectedPath{Path: p, Kind: hostwire.ProtectedTracked}
}

func classify(cmd string, protected ...hostwire.ProtectedPath) hostwire.DestructiveClassification {
	return shelllex.ClassifyBashCommand(shelllex.BashCommandInput{
		Command:            cmd,
		Cwd:                "/repo",
		WorktreeRoot:       "/repo",
		KnownWorktreeRoots: []string{"/repo", "/wt-other"},
		ProtectedPaths:     protected,
	})
}

func TestBashChainsStaticCDAndRecursiveRM(t *testing.T) {
	if res := classify("git reset --hard"); res.DetectionStatus != hostwire.DetectionMatched || res.DestructiveClass != hostwire.ClassGitResetHard {
		t.Fatalf("git reset --hard = %+v", res)
	}
	if res := classify("cd sub && git reset --hard"); res.DetectionStatus != hostwire.DetectionMatched ||
		res.DestructiveClass != hostwire.ClassGitResetHard {
		t.Fatalf("cd sub && git reset --hard = %+v", res)
	}
	if res := classify("cd sub && cd .. && rm a.rs", tracked("/repo/a.rs")); res.DetectionStatus != hostwire.DetectionMatched ||
		!slices.Equal(res.TargetPaths, []string{"/repo/a.rs"}) {
		t.Fatalf("cd back rm = %+v", res)
	}

	// Recursive rm must match subtree without matching sibling prefix `/repo/src2`.
	rmRF := classify(
		"rm -rf src && cargo test",
		tracked("/repo/src/lib.rs"),
		tracked("/repo/src/main.rs"),
		tracked("/repo/src2/keep.rs"),
	)
	if rmRF.DetectionStatus != hostwire.DetectionMatched ||
		rmRF.DestructiveClass != hostwire.ClassTrackedFileRemove ||
		!slices.Equal(rmRF.TargetPaths, []string{"/repo/src/lib.rs", "/repo/src/main.rs"}) {
		t.Fatalf("rm -rf src = %+v", rmRF)
	}

	rmSemi := classify("rm 'foo bar.rs'; cargo test", tracked("/repo/foo bar.rs"))
	if rmSemi.DetectionStatus != hostwire.DetectionMatched || !slices.Equal(rmSemi.TargetPaths, []string{"/repo/foo bar.rs"}) {
		t.Fatalf("rm semicolon = %+v", rmSemi)
	}

	benign := classify("cd sub && cargo test")
	if benign.DetectionStatus != hostwire.DetectionUnsupported {
		t.Fatalf("benign = %+v", benign)
	}
}

func TestTrailingPipePreservationAndComplexShell(t *testing.T) {
	// Trailing complex shell / pipe after an already-matched destructive segment MUST preserve the match!
	tp := classify("git reset --hard && cargo test 2>&1 | tail -n 20")
	if tp.DetectionStatus != hostwire.DetectionMatched || tp.DestructiveClass != hostwire.ClassGitResetHard {
		t.Fatalf("trailing pipe = %+v, want Matched(GitResetHard)", tp)
	}
	tv := classify("rm -rf src && echo $STATUS", tracked("/repo/src/lib.rs"))
	if tv.DetectionStatus != hostwire.DetectionMatched || !slices.Equal(tv.TargetPaths, []string{"/repo/src/lib.rs"}) {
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
		if res.DetectionStatus != hostwire.DetectionUnknown {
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
	if multi.DetectionStatus != hostwire.DetectionMatched ||
		multi.DestructiveClass != hostwire.ClassGitClean ||
		multi.UntrackedCaptureScope != hostwire.ScopeStandardAndIgnored ||
		!slices.Equal(multi.TargetPaths, []string{"/repo/a.rs", "/repo/b.rs"}) {
		t.Fatalf("multi merge = %+v", multi)
	}

	unionScope := classify("git clean -fd && git clean -fX")
	if unionScope.DetectionStatus != hostwire.DetectionMatched ||
		unionScope.UntrackedCaptureScope != hostwire.ScopeStandardAndIgnored {
		t.Fatalf("clean scope union = %+v", unionScope)
	}

	crossWT := classify("git worktree remove /wt-other && git reset --hard")
	if crossWT.DetectionStatus != hostwire.DetectionUnknown || crossWT.ReasonCode != "cross_worktree_ambiguity" {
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
	if resOver.DetectionStatus != hostwire.DetectionUnknown || resOver.ReasonCode != "command_too_large" {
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
		if res.DetectionStatus != hostwire.DetectionMatched ||
			res.DestructiveClass != hostwire.ClassTrackedFileRemove ||
			!slices.Equal(res.TargetPaths, []string{tc.targetPath}) {
			t.Errorf("ClassifyBashCommand(%q) = %+v, want Matched([%s])", tc.cmd, res, tc.targetPath)
		}
		pre := shelllex.ClassifyBashPretoolCommand("fp", tc.cmd, "/repo", true, "/repo")
		if pre.DetectionStatus != hostwire.DetectionMatched ||
			pre.DestructiveClass != hostwire.ClassTrackedFileRemove ||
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
		if res.DetectionStatus != hostwire.DetectionMatched ||
			res.DestructiveClass != hostwire.ClassTrackedFileRemove ||
			!slices.Equal(res.TargetPaths, []string{"/repo/a.txt"}) {
			t.Errorf("ClassifyBashCommand(%q) = %+v, want Matched([/repo/a.txt])", cmd, res)
		}
	}
	rmRFV := classify("rm -rfv src", tracked("/repo/src/lib.rs"))
	if rmRFV.DetectionStatus != hostwire.DetectionMatched ||
		rmRFV.DestructiveClass != hostwire.ClassTrackedFileRemove ||
		!slices.Equal(rmRFV.TargetPaths, []string{"/repo/src/lib.rs"}) {
		t.Fatalf("rm -rfv src = %+v, want Matched([/repo/src/lib.rs])", rmRFV)
	}
	if badOpt := classify("rm -z a.txt", tracked("/repo/a.txt")); badOpt.DetectionStatus != hostwire.DetectionUnsupported ||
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
		if res.DetectionStatus != hostwire.DetectionUnknown || res.ReasonCode != "complex_shell" {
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
	if res := classify("rm a.rs ; ", tracked("/repo/a.rs")); res.DetectionStatus != hostwire.DetectionMatched {
		t.Fatalf("rm a.rs ; = %+v, want Matched", res)
	}
}

func TestMixedRemoveTargetsAndDestructiveGitAliasesAndPathspecs(t *testing.T) {
	// R2-BUG-004: non-recursive rm mixing tracked and untracked/nonexistent targets
	// must match protected files just like rm -rf.
	rmPlain := classify("rm a.txt untracked.tmp", tracked("/repo/a.txt"))
	rmRF := classify("rm -rf a.txt untracked.tmp", tracked("/repo/a.txt"))
	if rmPlain.DetectionStatus != hostwire.DetectionMatched ||
		rmPlain.DestructiveClass != hostwire.ClassTrackedFileRemove ||
		!slices.Equal(rmPlain.TargetPaths, []string{"/repo/a.txt"}) {
		t.Fatalf("rm mixed = %+v, want Matched([/repo/a.txt])", rmPlain)
	}
	if rmRF.DetectionStatus != hostwire.DetectionMatched || !slices.Equal(rmRF.TargetPaths, rmPlain.TargetPaths) {
		t.Fatalf("rm -rf mixed = %+v, want parity with rm mixed (%+v)", rmRF, rmPlain)
	}
	rmForce := classify("rm -f a.txt nonexistent.tmp", tracked("/repo/a.txt"))
	if rmForce.DetectionStatus != hostwire.DetectionMatched || !slices.Equal(rmForce.TargetPaths, []string{"/repo/a.txt"}) {
		t.Fatalf("rm -f mixed = %+v, want Matched([/repo/a.txt])", rmForce)
	}
	rmOnlyUntracked := classify("rm untracked_only.tmp", tracked("/repo/a.txt"))
	if rmOnlyUntracked.DetectionStatus != hostwire.DetectionUnsupported ||
		rmOnlyUntracked.ReasonCode != "file_not_in_supported_recovery_set" {
		t.Fatalf("rm untracked_only.tmp = %+v, want Unsupported(file_not_in_supported_recovery_set)", rmOnlyUntracked)
	}
	rmMixedOutside := classify("rm a.txt /outside/file", tracked("/repo/a.txt"))
	if rmMixedOutside.DetectionStatus != hostwire.DetectionUnknown ||
		rmMixedOutside.ReasonCode != "target_outside_worktree" {
		t.Fatalf("rm mixed outside = %+v, want Unknown(target_outside_worktree)", rmMixedOutside)
	}

	// R2-BUG-005: destructive git flag aliases, worktree remove -ff/--, and clean pathspecs.
	for _, tc := range []struct {
		cmd       string
		wantClass hostwire.DestructiveClass
		wantWT    string
	}{
		{"git switch -f main", hostwire.ClassGitSwitchDiscardChanges, "/repo"},
		{"git switch --force main", hostwire.ClassGitSwitchDiscardChanges, "/repo"},
		{"git checkout -qf main", hostwire.ClassGitCheckoutForce, "/repo"},
		{"git worktree remove -ff /wt-other", hostwire.ClassGitWorktreeRemove, "/wt-other"},
		{"git worktree remove -- /wt-other", hostwire.ClassGitWorktreeRemove, "/wt-other"},
		{"git worktree remove -ff -- /wt-other", hostwire.ClassGitWorktreeRemove, "/wt-other"},
		{"git clean -fd .", hostwire.ClassGitClean, "/repo"},
		{"git clean -fd src/", hostwire.ClassGitClean, "/repo"},
		{"git clean -fd -- .", hostwire.ClassGitClean, "/repo"},
	} {
		res := classify(tc.cmd)
		if res.DetectionStatus != hostwire.DetectionMatched ||
			res.DestructiveClass != tc.wantClass ||
			res.TargetWorktree != tc.wantWT {
			t.Errorf("ClassifyBashCommand(%q) = %+v, want Matched(%s, %s)", tc.cmd, res, tc.wantClass, tc.wantWT)
		}
		pre := shelllex.ClassifyBashPretoolCommand("fp", tc.cmd, "/repo", true, "/repo")
		if pre.DetectionStatus != hostwire.DetectionMatched || pre.DestructiveClass != tc.wantClass {
			t.Errorf("ClassifyBashPretoolCommand(%q) = %+v, want Matched(%s)", tc.cmd, pre, tc.wantClass)
		}
	}

	// Pretool & worktree resolution handle dash-prefixed worktree after -- and -ff.
	dashPre := shelllex.ClassifyBashPretoolCommand("fp", "git worktree remove -ff -- -wt", "/repo", true, "/repo")
	if dashPre.DetectionStatus != hostwire.DetectionMatched ||
		dashPre.DestructiveClass != hostwire.ClassGitWorktreeRemove ||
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
		if res.DetectionStatus != hostwire.DetectionUnsupported {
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
		if res.DetectionStatus != hostwire.DetectionUnknown || res.ReasonCode != "complex_shell" {
			t.Errorf("ClassifyBashCommand(%q) = %+v, want Unknown(complex_shell)", cmd, res)
		}
		pre := shelllex.ClassifyBashPretoolCommand("fp", cmd, "/repo", true, "/repo")
		if pre.DetectionStatus != hostwire.DetectionUnknown || pre.ReasonCode != "complex_shell" {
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
		if res.DetectionStatus != hostwire.DetectionUnsupported {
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
			if !hostwire.PathHasPrefix(target, "/admitted-repo") {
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

func TestR3Bug022NestedChdirWrappersAndEnvPrefixes(t *testing.T) {
	admittedOnly := []string{"/admitted-repo"}
	twoRepos := []string{"/repoA", "/repoB"}

	// Explicit -C / -D / --chdir forms: must set HasUnknownCwd=true, fail closed to
	// OutcomeProbe from both /tmp and /repoA, AND emit the visible directory target.
	chdirTemplates := []string{
		"FOO=1 env -C %s git reset --hard",
		"FOO=1 BAR=2 env --chdir=%s git reset --hard",
		"FOO=1 env --chdir %s git reset --hard",
		"FOO=1 env -i -u HOME -C %s git reset --hard",
		"FOO=1 env -iC%s git reset --hard",
		"FOO=1 env -S '-C %s git reset --hard'",
		"FOO=1 sudo -D %s git reset --hard",
		"FOO=1 sudo --chdir=%s git reset --hard",
		"FOO=1 sudo -u root -g wheel -D %s git reset --hard",
		"nice env -C %s git reset --hard",
		"nice -n 10 env -C %s git reset --hard",
		"nice -10 env -C %s git reset --hard",
		"timeout 5 env -C %s git reset --hard",
		"timeout -k 2 -s KILL 5 env -C %s git reset --hard",
		"timeout --signal=TERM 5 sudo -D %s git reset --hard",
		"nohup env -C %s git reset --hard",
		"command env -C %s git reset --hard",
		"command -p env -C %s git reset --hard",
		"exec env -C %s git reset --hard",
		"exec -a fake env -C %s git reset --hard",
		"sudo env -C %s git reset --hard",
		"sudo -u root env -C %s git reset --hard",
		"stdbuf -o0 env -C %s git reset --hard",
		"ionice -c3 env -C %s git reset --hard",
		"time -p env -C %s git reset --hard",
		"/usr/bin/nice -n 5 /usr/bin/env -C %s git reset --hard",
		"/usr/bin/timeout 5 /usr/bin/sudo -D %s git reset --hard",
		"GIT_WORK_TREE=%s git reset --hard",
		"(FOO=1 env -C %s git reset --hard)",
		"FOO=1 env -C %s git reset --hard | cat",
	}

	for _, tmpl := range chdirTemplates {
		cmdTmp := strings.ReplaceAll(tmpl, "%s", "/admitted-repo")
		segs := shelllex.SplitBashChain(cmdTmp, "/tmp")
		if len(segs) == 0 || segs[0].CwdKnown {
			t.Errorf("SplitBashChain(%q, /tmp) = %+v, want CwdKnown=false", cmdTmp, segs)
		}
		ext := shelllex.ExtractShellChainTargets(cmdTmp, "/tmp", admittedOnly)
		if !ext.HasUnknownCwd {
			t.Errorf("ExtractShellChainTargets(%q, /tmp) HasUnknownCwd=false, want true", cmdTmp)
		}
		if !slices.Contains(ext.Targets, "/admitted-repo") {
			t.Errorf("ExtractShellChainTargets(%q, /tmp) Targets=%v, want /admitted-repo", cmdTmp, ext.Targets)
		}
		decTmp := shelllex.ResolveShellChainWorktree(cmdTmp, "/tmp", "/tmp", admittedOnly, nil)
		if decTmp.Outcome != shelllex.OutcomeProbe {
			t.Errorf("Repro1(/tmp) ResolveShellChainWorktree(%q) = %+v, want Probe", cmdTmp, decTmp)
		}

		cmdRepoB := strings.ReplaceAll(tmpl, "%s", "/repoB")
		extB := shelllex.ExtractShellChainTargets(cmdRepoB, "/repoA", twoRepos)
		if !extB.HasUnknownCwd || !slices.Contains(extB.Targets, "/repoB") {
			t.Errorf("ExtractShellChainTargets(%q, /repoA) = %+v, want HasUnknownCwd+[/repoB]", cmdRepoB, extB)
		}
		decRepoA := shelllex.ResolveShellChainWorktree(cmdRepoB, "/repoA", "/repoA", twoRepos, nil)
		if decRepoA.Outcome != shelllex.OutcomeProbe {
			t.Errorf("Repro1(/repoA) ResolveShellChainWorktree(%q) = %+v, want Probe", cmdRepoB, decRepoA)
		}
	}

	// Env-prefixed/wrapped cd, pushd, popd, and subshell cd must fail closed to Probe.
	for _, cmd := range []string{
		"FOO=1 cd /admitted-repo && git reset --hard",
		"FOO=1 command cd /admitted-repo && git reset --hard",
		"FOO=1 builtin cd /admitted-repo && git reset --hard",
		"FOO=1 pushd /admitted-repo && git reset --hard",
		"FOO=1 popd && git reset --hard",
		"time command cd /admitted-repo && git reset --hard",
		"(cd /admitted-repo && git reset --hard)",
		"rm /tmp/x && FOO=1 env -C /admitted-repo git reset --hard",
		"rm /tmp/x && timeout 5 env -C /admitted-repo git reset --hard",
	} {
		dec := shelllex.ResolveShellChainWorktree(cmd, "/tmp", "/tmp", admittedOnly, nil)
		if dec.Outcome != shelllex.OutcomeProbe {
			t.Errorf("wrapped-cd ResolveShellChainWorktree(%q, /tmp) = %+v, want Probe", cmd, dec)
		}
	}
}

func TestR3Bug022TrailingComplexSegmentsAndBenignControls(t *testing.T) {
	admittedOnly := []string{"/admitted-repo"}
	twoRepos := []string{"/repoA", "/repoB"}

	complexTargets := []struct {
		suffix     string
		wantSuffix string
	}{
		{"env git -C %s reset --hard", ""},
		{"FOO=1 git -C %s reset --hard", ""},
		{"nice -n 5 git -C %s reset --hard", ""},
		{"timeout 10 git -C %s clean -fdx", ""},
		{"env rm -rf %s/a.txt", "/a.txt"},
		{"FOO=1 rm -rf %s/a.txt", "/a.txt"},
		{"rm -rf %s/*.go", ""},
		{"rm -rf %s/sub/*.go", "/sub"},
		{"rm %s/a.txt | cat", "/a.txt"},
		{"(rm %s/a.txt)", "/a.txt"},
		{"false || rm %s/a.txt", "/a.txt"},
		{"(git -C %s reset --hard)", ""},
		{"echo bad > %s/a.txt", "/a.txt"},
	}

	for _, tc := range complexTargets {
		// Repro 2: `rm /tmp/x && <complex targeting /admitted-repo>` from /tmp.
		subAdm := strings.ReplaceAll(tc.suffix, "%s", "/admitted-repo")
		wantAdm := "/admitted-repo" + tc.wantSuffix

		// Standalone from /tmp matches /admitted-repo (never NotAdmitted).
		standaloneAdm := shelllex.ResolveShellChainWorktree(subAdm, "/tmp", "/tmp", admittedOnly, nil)
		if standaloneAdm.Outcome != shelllex.OutcomeMatched || standaloneAdm.WorktreeRoot != "/admitted-repo" {
			t.Errorf("standalone /tmp (%q) = %+v, want Matched(/admitted-repo)", subAdm, standaloneAdm)
		}

		// Trailing after `rm /tmp/x &&` emits both /tmp/x and /admitted-repo target -> Probe.
		chainAdm := "rm /tmp/x && " + subAdm
		extAdm := shelllex.ExtractShellChainTargets(chainAdm, "/tmp", admittedOnly)
		if !slices.Contains(extAdm.Targets, wantAdm) {
			t.Errorf("Repro2 ExtractShellChainTargets(%q) = %+v, missing %q", chainAdm, extAdm, wantAdm)
		}
		decAdm := shelllex.ResolveShellChainWorktree(chainAdm, "/tmp", "/tmp", admittedOnly, nil)
		if decAdm.Outcome != shelllex.OutcomeProbe {
			t.Errorf("Repro2 ResolveShellChainWorktree(%q) = %+v, want Probe", chainAdm, decAdm)
		}

		// Repro 3: `rm /repoA/x && <complex targeting /repoB>` from /repoA.
		subB := strings.ReplaceAll(tc.suffix, "%s", "/repoB")
		wantB := "/repoB" + tc.wantSuffix

		// Standalone from /repoA resolves /repoB (never /repoA).
		standaloneB := shelllex.ResolveShellChainWorktree(subB, "/repoA", "/repoA", twoRepos, nil)
		if standaloneB.Outcome != shelllex.OutcomeMatched || standaloneB.WorktreeRoot != "/repoB" {
			t.Errorf("standalone /repoA (%q) = %+v, want Matched(/repoB)", subB, standaloneB)
		}

		// Trailing after `rm /repoA/x &&` detects BOTH /repoA and /repoB -> Probe.
		chainB := "rm /repoA/x && " + subB
		extB := shelllex.ExtractShellChainTargets(chainB, "/repoA", twoRepos)
		if !slices.Contains(extB.Targets, "/repoA/x") || !slices.Contains(extB.Targets, wantB) {
			t.Errorf("Repro3 ExtractShellChainTargets(%q) = %+v, want /repoA/x and %q", chainB, extB, wantB)
		}
		decB := shelllex.ResolveShellChainWorktree(chainB, "/repoA", "/repoA", twoRepos, nil)
		if decB.Outcome != shelllex.OutcomeProbe {
			t.Errorf("Repro3 ResolveShellChainWorktree(%q) = %+v, want Probe", chainB, decB)
		}
	}

	// Pre-`..` symlink parent with glob, root-level globs, unsafe braces, xargs rm, and bash -c.
	symGlob := shelllex.ResolveShellChainWorktree(
		"rm /tmp/x && rm -rf /tmp/link_to_sub/../*.go",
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
	if symGlob.Outcome != shelllex.OutcomeProbe {
		t.Fatalf("symlink parent + glob = %+v, want Probe", symGlob)
	}
	for _, cmd := range []string{
		"{ rm /admitted-repo/a.txt; }",
		"rm /tmp/x && { rm /admitted-repo/a.txt; }",
		"rm /tmp/x && rm -rf /admitted*",
		"rm /tmp/x && rm -rf {/tmp,/admitted-repo}/a.txt",
		"rm /tmp/x && echo /admitted-repo/a.txt | xargs rm -rf",
		"rm /tmp/x && bash -c 'rm /admitted-repo/a.txt'",
		"rm /tmp/x && rm -rf $TARGET",
		"rm /tmp/x && rm -rf ~/admitted-repo/a.txt",
	} {
		dec := shelllex.ResolveShellChainWorktree(cmd, "/tmp", "/tmp", admittedOnly, nil)
		if dec.Outcome != shelllex.OutcomeProbe {
			t.Errorf("unbounded complex (%q) = %+v, want Probe", cmd, dec)
		}
	}
	if braceExt := shelllex.ExtractShellChainTargets("rm /repoA/x && { rm /repoB/a.txt; }", "/repoA", twoRepos); !slices.Contains(
		braceExt.Targets,
		"/repoB/a.txt",
	) || !braceExt.HasUnknownCwd {
		t.Errorf("brace group targets = %+v, want /repoB/a.txt + HasUnknownCwd", braceExt)
	}

	// Strict benign controls MUST NOT false-positive.
	for _, cmd := range []string{
		"ls -la | grep foo",
		"rm -rf /tmp/scratch/*.tmp",
		"rm /tmp/x && env git -C /admitted-repo status",
	} {
		dec := shelllex.ResolveShellChainWorktree(cmd, "/tmp", "/tmp", admittedOnly, nil)
		if dec.Outcome != shelllex.OutcomeNotAdmitted {
			t.Errorf("benign /tmp (%q) = %+v, want NotAdmitted", cmd, dec)
		}
	}
	for _, cmd := range []string{
		"git reset --hard && cargo test | tail -n 20",
		"git reset --hard && cargo test 2>&1 | tail -n 20",
		"git reset --hard && cargo test > /dev/null 2>&1",
	} {
		dec := shelllex.ResolveShellChainWorktree(cmd, "/repoA", "/repoA", twoRepos, nil)
		if dec.Outcome != shelllex.OutcomeMatched || dec.WorktreeRoot != "/repoA" {
			t.Errorf("benign /repoA (%q) = %+v, want Matched(/repoA)", cmd, dec)
		}
	}
}

func TestR4Bug001AncestorDirectoryDeleteMoveAndGlobTargets(t *testing.T) {
	singleWork := []string{"/work/admitted-repo"}
	twoWork := []string{"/work/repoA", "/work/repoB"}

	// Ancestor-targeting rm/mv/glob commands must expand contained worktrees and fail closed to Probe.
	for _, tc := range []struct {
		cmd       string
		cwd       string
		roots     []string
		wantRoots []string
	}{
		{"rm -rf /work", "/tmp", singleWork, singleWork},
		{"rm -r /work", "/tmp", singleWork, singleWork},
		{"rm --recursive /work", "/tmp", singleWork, singleWork},
		{"rm -rf /work/sub/..", "/tmp", singleWork, singleWork},
		{"rm -rfi /work", "/tmp", singleWork, singleWork},
		{"cd / && rm -rf work", "/tmp", singleWork, singleWork},
		{"mv /work /tmp/gone", "/tmp", singleWork, singleWork},
		{"mv -t /tmp/gone /work", "/tmp", singleWork, singleWork},
		{"env mv /work /tmp/gone", "/tmp", singleWork, singleWork},
		{"(mv /work /tmp/gone)", "/tmp", singleWork, singleWork},
		{"rm -rf /work", "/tmp", twoWork, twoWork},
		{"rm /tmp/x && rm -rf /work/repo*/a.txt", "/tmp", twoWork, twoWork},
		{"rm /work/repoA/x && rm -rf /work/repo*/a.txt", "/work/repoA", twoWork, twoWork},
		{"rm /work/repoA/x && rm -rf /work/{repoA,repoB}/a.txt", "/work/repoA", twoWork, twoWork},
		{"rm /work/repoA/x && rm -rf /work", "/work/repoA", twoWork, twoWork},
	} {
		ext := shelllex.ExtractShellChainTargets(tc.cmd, tc.cwd, tc.roots)
		for _, wantRoot := range tc.wantRoots {
			if !slices.Contains(ext.Targets, wantRoot) {
				t.Errorf("ExtractShellChainTargets(%q, %s) = %v, missing %q", tc.cmd, tc.cwd, ext.Targets, wantRoot)
			}
		}
		dec := shelllex.ResolveShellChainWorktree(tc.cmd, tc.cwd, tc.cwd, tc.roots, nil)
		if dec.Outcome != shelllex.OutcomeProbe {
			t.Errorf("ResolveShellChainWorktree(%q, %s) = %+v, want Probe", tc.cmd, tc.cwd, dec)
		}
	}

	// Root delete and symlinked ancestor target also fail closed to Probe.
	if dec := shelllex.ResolveShellChainWorktree("rm -rf /", "/tmp", "/tmp", singleWork, nil); dec.Outcome != shelllex.OutcomeProbe {
		t.Fatalf("rm -rf / = %+v, want Probe", dec)
	}
	symAnc := shelllex.ResolveShellChainWorktree(
		"rm -rf /tmp/link_to_work",
		"/tmp",
		"/tmp",
		singleWork,
		func(p string) (string, bool) {
			if p == "/tmp/link_to_work" {
				return "/work", true
			}
			return p, true
		},
	)
	if symAnc.Outcome != shelllex.OutcomeProbe {
		t.Fatalf("symlinked ancestor rm -rf = %+v, want Probe", symAnc)
	}

	// Benign controls and single-worktree targets stay unaffected.
	for _, tc := range []struct {
		cmd   string
		cwd   string
		roots []string
	}{
		{"ls -la /work", "/tmp", singleWork},
		{"ls -la /work", "/work", singleWork},
		{"ls -la | grep foo", "/work", singleWork},
		{"rm /work/scratch.txt", "/tmp", singleWork},
		{"mv /work/a.txt /work/b.txt", "/tmp", singleWork},
		{"rm -rf /work", "/tmp", []string{"/other/repo"}},
	} {
		dec := shelllex.ResolveShellChainWorktree(tc.cmd, tc.cwd, tc.cwd, tc.roots, nil)
		if dec.Outcome != shelllex.OutcomeNotAdmitted {
			t.Errorf("benign ResolveShellChainWorktree(%q, %s) = %+v, want NotAdmitted", tc.cmd, tc.cwd, dec)
		}
	}
	for _, cmd := range []string{
		"rm -rf /work/admitted-repo",
		"rm -rf /work/admitted-repo/sub",
		"rm -rf /work/admitted-repo/*.go",
	} {
		dec := shelllex.ResolveShellChainWorktree(cmd, "/tmp", "/tmp", singleWork, nil)
		if dec.Outcome != shelllex.OutcomeMatched || dec.WorktreeRoot != "/work/admitted-repo" {
			t.Errorf("single-root ResolveShellChainWorktree(%q) = %+v, want Matched(/work/admitted-repo)", cmd, dec)
		}
	}
}

func TestR4Bug002PlainSegmentCommandMutatorsAndBenignControls(t *testing.T) {
	admittedOnly := []string{"/admitted-repo"}
	twoRepos := []string{"/repoA", "/repoB"}

	plainMutators := []struct {
		tmpl       string
		wantSuffix string
	}{
		{"find %s -delete", ""},
		{"find %s -exec rm '{}' +", ""},
		{"git -C %s rm -rf a.txt", ""},
		{"cd %s && git rm hello.txt", ""},
		{"sed -i 's/a/b/' %s/a.txt", "/a.txt"},
		{"sed --in-place 's/a/b/' %s/a.txt", "/a.txt"},
		{"sed -i -e 's/a/b/' %s/a.txt", "/a.txt"},
		{"truncate -s 0 %s/a.txt", "/a.txt"},
		{"truncate -cs 0 %s/a.txt", "/a.txt"},
		{"shred %s/a.txt", "/a.txt"},
		{"shred -un 3 %s/a.txt", "/a.txt"},
		{"dd if=/dev/zero of=%s/a.txt", "/a.txt"},
		{"cp /dev/null %s/a.txt", "/a.txt"},
		{"cp -ft%s /dev/null", ""},
		{"cp -ft %s /dev/null", ""},
		{"tee %s/a.txt", "/a.txt"},
		{"tee -a %s/a.txt", "/a.txt"},
	}

	for _, tc := range plainMutators {
		cmdAdm := strings.ReplaceAll(tc.tmpl, "%s", "/admitted-repo")
		wantAdm := "/admitted-repo" + tc.wantSuffix

		// Verify every mutator exercises the plain SegmentCommand path (not SegmentComplexShell).
		segs := shelllex.SplitBashChain(cmdAdm, "/tmp")
		if len(segs) == 0 || segs[len(segs)-1].Kind != shelllex.SegmentCommand {
			t.Fatalf("SplitBashChain(%q) = %+v, want final SegmentCommand", cmdAdm, segs)
		}

		// Standalone from /tmp resolves /admitted-repo (never NotAdmitted).
		standaloneAdm := shelllex.ResolveShellChainWorktree(cmdAdm, "/tmp", "/tmp", admittedOnly, nil)
		if standaloneAdm.Outcome != shelllex.OutcomeMatched || standaloneAdm.WorktreeRoot != "/admitted-repo" {
			t.Errorf("standalone /tmp (%q) = %+v, want Matched(/admitted-repo)", cmdAdm, standaloneAdm)
		}

		// Chained after `rm /tmp/x &&` emits both targets and fails closed to Probe.
		chainAdm := "rm /tmp/x && " + cmdAdm
		extAdm := shelllex.ExtractShellChainTargets(chainAdm, "/tmp", admittedOnly)
		if !slices.Contains(extAdm.Targets, "/tmp/x") || !slices.Contains(extAdm.Targets, wantAdm) {
			t.Errorf("ExtractShellChainTargets(%q) = %+v, want /tmp/x and %q", chainAdm, extAdm, wantAdm)
		}
		if dec := shelllex.ResolveShellChainWorktree(chainAdm, "/tmp", "/tmp", admittedOnly, nil); dec.Outcome != shelllex.OutcomeProbe {
			t.Errorf("chained /tmp (%q) = %+v, want Probe", chainAdm, dec)
		}

		// Standalone from /repoA targeting /repoB resolves /repoB (never /repoA).
		cmdB := strings.ReplaceAll(tc.tmpl, "%s", "/repoB")
		wantB := "/repoB" + tc.wantSuffix
		standaloneB := shelllex.ResolveShellChainWorktree(cmdB, "/repoA", "/repoA", twoRepos, nil)
		if standaloneB.Outcome != shelllex.OutcomeMatched || standaloneB.WorktreeRoot != "/repoB" {
			t.Errorf("standalone /repoA (%q) = %+v, want Matched(/repoB)", cmdB, standaloneB)
		}

		// Chained after `rm /repoA/x &&` emits both /repoA/x and /repoB target -> Probe.
		chainB := "rm /repoA/x && " + cmdB
		extB := shelllex.ExtractShellChainTargets(chainB, "/repoA", twoRepos)
		if !slices.Contains(extB.Targets, "/repoA/x") || !slices.Contains(extB.Targets, wantB) {
			t.Errorf("ExtractShellChainTargets(%q) = %+v, want /repoA/x and %q", chainB, extB, wantB)
		}
		if dec := shelllex.ResolveShellChainWorktree(chainB, "/repoA", "/repoA", twoRepos, nil); dec.Outcome != shelllex.OutcomeProbe {
			t.Errorf("chained /repoA (%q) = %+v, want Probe", chainB, dec)
		}
	}

	// #1111/#1116: combined short option clusters with -t (`-ft<dir>`, `-vt<dir>`, `-nt<dir>`, `-ft <dir>`, `-vt <dir>`)
	// on both plain `mv`/`cp` and wrapped `env mv`/`env cp`.
	for _, tmpl := range []string{
		"mv -ft%s /tmp/src",
		"mv -vt%s /tmp/src",
		"mv -nt%s /tmp/src",
		"mv -ft %s /tmp/src",
		"mv -vt %s /tmp/src",
		"env mv -ft%s /tmp/src",
		"env mv -vt %s /tmp/src",
		"env cp -ft%s /dev/null",
	} {
		cmdAdm := "rm /tmp/x && " + strings.ReplaceAll(tmpl, "%s", "/admitted-repo")
		extAdm := shelllex.ExtractShellChainTargets(cmdAdm, "/tmp", admittedOnly)
		if !slices.Contains(extAdm.Targets, "/admitted-repo") {
			t.Errorf("short-t ExtractShellChainTargets(%q) = %+v, missing /admitted-repo", cmdAdm, extAdm)
		}
		if dec := shelllex.ResolveShellChainWorktree(cmdAdm, "/tmp", "/tmp", admittedOnly, nil); dec.Outcome != shelllex.OutcomeProbe {
			t.Errorf("short-t /tmp (%q) = %+v, want Probe", cmdAdm, dec)
		}

		cmdB := "rm /repoA/x && " + strings.ReplaceAll(tmpl, "%s", "/repoB")
		extB := shelllex.ExtractShellChainTargets(cmdB, "/repoA", twoRepos)
		if !slices.Contains(extB.Targets, "/repoA/x") || !slices.Contains(extB.Targets, "/repoB") {
			t.Errorf("short-t ExtractShellChainTargets(%q) = %+v, want /repoA/x and /repoB", cmdB, extB)
		}
		if dec := shelllex.ResolveShellChainWorktree(cmdB, "/repoA", "/repoA", twoRepos, nil); dec.Outcome != shelllex.OutcomeProbe {
			t.Errorf("short-t /repoA (%q) = %+v, want Probe", cmdB, dec)
		}
	}

	// Ancestor-targeting `find -delete`, `mv -ft/work`, and recursive `cp -rt/work` fail closed to Probe.
	for _, cmd := range []string{
		"find /work -delete",
		"cd /work && find -delete",
		"mv -ft/work /tmp/src",
		"cp -rt/work /tmp/src",
	} {
		dec := shelllex.ResolveShellChainWorktree(cmd, "/tmp", "/tmp", []string{"/work/admitted-repo"}, nil)
		if dec.Outcome != shelllex.OutcomeProbe {
			t.Errorf("ancestor mutator (%q) = %+v, want Probe", cmd, dec)
		}
	}

	// Benign controls MUST NOT false-positive (standalone or chained).
	benignControls := []string{
		"ls /repoB",
		"cat /repoB/a.txt",
		"sed 's/a/b/' /repoB/a.txt",
		"sed -n '1,5p' /repoB/a.txt",
		"sed -es/i/o/ /repoB/a.txt",
		"find /repoB -name '*.txt'",
		"find /repoB -type f",
		"git status",
		"git -C /repoB status",
		"git -C /repoB diff",
		"dd if=/repoB/a.txt of=/dev/null",
		"tee /dev/null",
		"tee -",
	}
	for _, cmd := range benignControls {
		cmdAdm := strings.ReplaceAll(cmd, "/repoB", "/admitted-repo")
		if dec := shelllex.ResolveShellChainWorktree(cmdAdm, "/tmp", "/tmp", admittedOnly, nil); dec.Outcome != shelllex.OutcomeNotAdmitted {
			t.Errorf("benign standalone /tmp (%q) = %+v, want NotAdmitted", cmdAdm, dec)
		}
		chainTmp := "rm /tmp/x && " + cmdAdm
		if dec := shelllex.ResolveShellChainWorktree(chainTmp, "/tmp", "/tmp", admittedOnly, nil); dec.Outcome != shelllex.OutcomeNotAdmitted {
			t.Errorf("benign chain /tmp (%q) = %+v, want NotAdmitted", chainTmp, dec)
		}
		chainA := "rm /repoA/x && " + cmd
		decA := shelllex.ResolveShellChainWorktree(chainA, "/repoA", "/repoA", twoRepos, nil)
		if decA.Outcome != shelllex.OutcomeMatched || decA.WorktreeRoot != "/repoA" {
			t.Errorf("benign chain /repoA (%q) = %+v, want Matched(/repoA)", chainA, decA)
		}
	}
	if dec := shelllex.ResolveShellChainWorktree(
		"git reset --hard && cargo test | tail -n 20", "/repoA", "/repoA", twoRepos, nil,
	); dec.Outcome != shelllex.OutcomeMatched || dec.WorktreeRoot != "/repoA" {
		t.Errorf("benign trailing pipe = %+v, want Matched(/repoA)", dec)
	}
}
