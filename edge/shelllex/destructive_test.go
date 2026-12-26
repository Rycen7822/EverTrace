package shelllex_test

import (
	"slices"
	"testing"

	"evertrace/edge/shelllex"
	"evertrace/edge/wire"
)

func TestClassifyRemoveEndOfOptionsAndCombinedFlags(t *testing.T) {
	base := shelllex.DestructiveCommandInput{
		Program:      "rm",
		Cwd:          "/repo",
		WorktreeRoot: "/repo",
		ProtectedPaths: []wire.ProtectedPath{
			{Path: "/repo/a.txt", Kind: wire.ProtectedTracked},
			{Path: "/repo/-f", Kind: wire.ProtectedTracked},
			{Path: "/repo/-secret.txt", Kind: wire.ProtectedTracked},
			{Path: "/repo/--", Kind: wire.ProtectedTracked},
		},
	}

	matchedCases := []struct {
		name        string
		program     string
		args        []string
		wantTargets []string
	}{
		{name: "end-of-opts dash-f", program: "rm", args: []string{"--", "-f"}, wantTargets: []string{"/repo/-f"}},
		{name: "end-of-opts dash-secret", program: "rm", args: []string{"--", "-secret.txt"}, wantTargets: []string{"/repo/-secret.txt"}},
		{name: "end-of-opts literal double-dash", program: "rm", args: []string{"--", "--"}, wantTargets: []string{"/repo/--"}},
		{
			name:        "flags before end-of-opts",
			program:     "rm",
			args:        []string{"-fd", "--", "-f", "-secret.txt"},
			wantTargets: []string{"/repo/-f", "/repo/-secret.txt"},
		},
		{name: "unlink end-of-opts", program: "unlink", args: []string{"--", "-f"}, wantTargets: []string{"/repo/-f"}},
		{name: "rmdir end-of-opts", program: "rmdir", args: []string{"--", "-f"}, wantTargets: []string{"/repo/-f"}},
		{name: "combined -fd", program: "rm", args: []string{"-fd", "a.txt"}, wantTargets: []string{"/repo/a.txt"}},
		{name: "combined -df", program: "rm", args: []string{"-df", "a.txt"}, wantTargets: []string{"/repo/a.txt"}},
		{name: "combined -fv", program: "rm", args: []string{"-fv", "a.txt"}, wantTargets: []string{"/repo/a.txt"}},
		{name: "combined -fdv", program: "rm", args: []string{"-fdv", "a.txt"}, wantTargets: []string{"/repo/a.txt"}},
		{name: "long --verbose", program: "rm", args: []string{"--verbose", "a.txt"}, wantTargets: []string{"/repo/a.txt"}},
	}
	for _, tc := range matchedCases {
		in := base
		in.Program = tc.program
		in.Args = tc.args
		res := shelllex.ClassifyDestructiveCommand(in)
		if res.DetectionStatus != wire.DetectionMatched ||
			res.DestructiveClass != wire.ClassTrackedFileRemove ||
			!slices.Equal(res.TargetPaths, tc.wantTargets) {
			t.Errorf("%s: got %+v, want Matched(%v)", tc.name, res, tc.wantTargets)
		}
	}

	for _, args := range [][]string{{"--"}, {"-fd"}, {"-fv", "--"}} {
		in := base
		in.Args = args
		res := shelllex.ClassifyDestructiveCommand(in)
		if res.DetectionStatus != wire.DetectionUnsupported || res.ReasonCode != "missing_file_target" {
			t.Errorf("args=%v: got %+v, want Unsupported(missing_file_target)", args, res)
		}
	}

	for _, args := range [][]string{
		{"-rf", "a.txt"},
		{"-z", "a.txt"},
		{"--unknown", "a.txt"},
		{"-", "a.txt"},
	} {
		in := base
		in.Args = args
		res := shelllex.ClassifyDestructiveCommand(in)
		if res.DetectionStatus != wire.DetectionUnsupported || res.ReasonCode != "unsupported_remove_options" {
			t.Errorf("args=%v: got %+v, want Unsupported(unsupported_remove_options)", args, res)
		}
	}

	in := base
	in.Args = []string{"--", "../a.txt"}
	if res := shelllex.ClassifyDestructiveCommand(in); res.DetectionStatus != wire.DetectionUnknown || res.ReasonCode != "non_strict_file_target" {
		t.Fatalf("parent segment after -- = %+v, want Unknown(non_strict_file_target)", res)
	}
	in.Args = []string{"--", "-*.txt"}
	if res := shelllex.ClassifyDestructiveCommand(in); res.DetectionStatus != wire.DetectionUnknown || res.ReasonCode != "dynamic_file_target" {
		t.Fatalf("glob after -- = %+v, want Unknown(dynamic_file_target)", res)
	}
}

func TestClassifyRemoveMixedProtectedAndUntrackedTargets(t *testing.T) {
	base := shelllex.DestructiveCommandInput{
		Program:      "rm",
		Cwd:          "/repo",
		WorktreeRoot: "/repo",
		ProtectedPaths: []wire.ProtectedPath{
			{Path: "/repo/a.txt", Kind: wire.ProtectedTracked},
			{Path: "/repo/b.txt", Kind: wire.ProtectedTracked},
			{Path: "/repo/-f", Kind: wire.ProtectedTracked},
			{Path: "/repo/anchor.txt", Kind: wire.ProtectedAttemptAnchor},
		},
	}

	matchedCases := []struct {
		name        string
		program     string
		args        []string
		wantTargets []string
	}{
		{
			name:        "tracked then untracked",
			program:     "rm",
			args:        []string{"a.txt", "untracked.tmp"},
			wantTargets: []string{"/repo/a.txt"},
		},
		{
			name:        "untracked then tracked",
			program:     "rm",
			args:        []string{"untracked.tmp", "a.txt"},
			wantTargets: []string{"/repo/a.txt"},
		},
		{
			name:        "force with nonexistent between tracked",
			program:     "rm",
			args:        []string{"-f", "a.txt", "nonexistent.tmp", "b.txt"},
			wantTargets: []string{"/repo/a.txt", "/repo/b.txt"},
		},
		{
			name:        "end-of-opts dash target with untracked",
			program:     "rm",
			args:        []string{"--", "-f", "untracked.tmp"},
			wantTargets: []string{"/repo/-f"},
		},
		{
			name:        "unlink mixed tracked and untracked",
			program:     "unlink",
			args:        []string{"a.txt", "untracked.tmp"},
			wantTargets: []string{"/repo/a.txt"},
		},
	}
	for _, tc := range matchedCases {
		in := base
		in.Program = tc.program
		in.Args = tc.args
		res := shelllex.ClassifyDestructiveCommand(in)
		if res.DetectionStatus != wire.DetectionMatched ||
			res.DestructiveClass != wire.ClassTrackedFileRemove ||
			!slices.Equal(res.TargetPaths, tc.wantTargets) {
			t.Errorf("%s: got %+v, want Matched(%v)", tc.name, res, tc.wantTargets)
		}
	}

	for _, args := range [][]string{
		{"untracked_only.tmp"},
		{"-f", "untracked1.tmp", "nonexistent.tmp"},
	} {
		in := base
		in.Args = args
		res := shelllex.ClassifyDestructiveCommand(in)
		if res.DetectionStatus != wire.DetectionUnsupported ||
			res.ReasonCode != "file_not_in_supported_recovery_set" {
			t.Errorf("args=%v: got %+v, want Unsupported(file_not_in_supported_recovery_set)", args, res)
		}
	}

	unknownCases := []struct {
		name       string
		args       []string
		wantReason string
	}{
		{name: "parent segment", args: []string{"a.txt", "../escape.txt"}, wantReason: "non_strict_file_target"},
		{name: "dot segment", args: []string{"a.txt", "./b.txt"}, wantReason: "non_strict_file_target"},
		{name: "dynamic glob", args: []string{"a.txt", "*.tmp"}, wantReason: "dynamic_file_target"},
		{name: "outside worktree with tracked", args: []string{"a.txt", "/outside/file"}, wantReason: "target_outside_worktree"},
		{name: "outside worktree with untracked", args: []string{"untracked.tmp", "/outside/file"}, wantReason: "target_outside_worktree"},
		{name: "mixed classes with untracked", args: []string{"a.txt", "untracked.tmp", "anchor.txt"}, wantReason: "mixed_destructive_classes"},
	}
	for _, tc := range unknownCases {
		in := base
		in.Args = tc.args
		res := shelllex.ClassifyDestructiveCommand(in)
		if res.DetectionStatus != wire.DetectionUnknown || res.ReasonCode != tc.wantReason {
			t.Errorf("%s: got %+v, want Unknown(%s)", tc.name, res, tc.wantReason)
		}
	}
}

func TestClassifyGitFlagAliasesWorktreeOptionsAndCleanPathspecs(t *testing.T) {
	base := shelllex.DestructiveCommandInput{
		Program:            "git",
		Cwd:                "/repo",
		WorktreeRoot:       "/repo",
		KnownWorktreeRoots: []string{"/repo", "/wt-b", "/repo/-wt"},
	}

	matchedGit := []struct {
		name      string
		args      []string
		wantClass wire.DestructiveClass
		wantWT    string
		wantScope wire.UntrackedCaptureScope
	}{
		{
			name:      "switch -f",
			args:      []string{"switch", "-f", "main"},
			wantClass: wire.ClassGitSwitchDiscardChanges,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "switch --force",
			args:      []string{"switch", "--force", "main"},
			wantClass: wire.ClassGitSwitchDiscardChanges,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "switch --discard-changes",
			args:      []string{"switch", "--discard-changes", "main"},
			wantClass: wire.ClassGitSwitchDiscardChanges,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "switch combined -qf",
			args:      []string{"switch", "-qf", "main"},
			wantClass: wire.ClassGitSwitchDiscardChanges,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "switch -fc create branch",
			args:      []string{"switch", "-fc", "feat"},
			wantClass: wire.ClassGitSwitchDiscardChanges,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "switch trailing -f before --",
			args:      []string{"switch", "main", "-f"},
			wantClass: wire.ClassGitSwitchDiscardChanges,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "checkout combined -qf",
			args:      []string{"checkout", "-qf", "main"},
			wantClass: wire.ClassGitCheckoutForce,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "checkout combined -qdf",
			args:      []string{"checkout", "-qdf", "main"},
			wantClass: wire.ClassGitCheckoutForce,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "checkout -fb create branch",
			args:      []string{"checkout", "-fb", "feat"},
			wantClass: wire.ClassGitCheckoutForce,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "checkout -qf before --",
			args:      []string{"checkout", "-qf", "--", "a.txt"},
			wantClass: wire.ClassGitCheckoutForce,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "worktree remove -ff",
			args:      []string{"worktree", "remove", "-ff", "/wt-b"},
			wantClass: wire.ClassGitWorktreeRemove,
			wantWT:    "/wt-b",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "worktree remove --",
			args:      []string{"worktree", "remove", "--", "/wt-b"},
			wantClass: wire.ClassGitWorktreeRemove,
			wantWT:    "/wt-b",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "worktree remove -ff --",
			args:      []string{"worktree", "remove", "-ff", "--", "/wt-b"},
			wantClass: wire.ClassGitWorktreeRemove,
			wantWT:    "/wt-b",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "worktree remove -- dash-prefixed dir",
			args:      []string{"worktree", "remove", "--", "-wt"},
			wantClass: wire.ClassGitWorktreeRemove,
			wantWT:    "/repo/-wt",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "clean -fd .",
			args:      []string{"clean", "-fd", "."},
			wantClass: wire.ClassGitClean,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "clean -fd src/",
			args:      []string{"clean", "-fd", "src/"},
			wantClass: wire.ClassGitClean,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "clean -fd -- .",
			args:      []string{"clean", "-fd", "--", "."},
			wantClass: wire.ClassGitClean,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "clean -fd -- -n deletes literal file -n",
			args:      []string{"clean", "-fd", "--", "-n"},
			wantClass: wire.ClassGitClean,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "clean -fdx src/",
			args:      []string{"clean", "-fdx", "src/"},
			wantClass: wire.ClassGitClean,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandardAndIgnored,
		},
		{
			name:      "clean -fdX -- dist/",
			args:      []string{"clean", "-fdX", "--", "dist/"},
			wantClass: wire.ClassGitClean,
			wantWT:    "/repo",
			wantScope: wire.ScopeIgnoredOnly,
		},
		{
			name:      "clean pathspec before -fd",
			args:      []string{"clean", ".", "-fd"},
			wantClass: wire.ClassGitClean,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
		{
			name:      "clean -fd src/ -x captures ignored",
			args:      []string{"clean", "-fd", "src/", "-x"},
			wantClass: wire.ClassGitClean,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandardAndIgnored,
		},
		{
			name:      "clean -qfd .",
			args:      []string{"clean", "-qfd", "."},
			wantClass: wire.ClassGitClean,
			wantWT:    "/repo",
			wantScope: wire.ScopeStandard,
		},
	}
	for _, tc := range matchedGit {
		in := base
		in.Args = tc.args
		res := shelllex.ClassifyDestructiveCommand(in)
		if res.DetectionStatus != wire.DetectionMatched ||
			res.DestructiveClass != tc.wantClass ||
			res.TargetWorktree != tc.wantWT ||
			res.UntrackedCaptureScope != tc.wantScope {
			t.Errorf(
				"%s: got %+v, want Matched(class=%s wt=%s scope=%s)",
				tc.name, res, tc.wantClass, tc.wantWT, tc.wantScope,
			)
		}
	}

	unsupportedGit := []struct {
		name       string
		args       []string
		wantReason string
	}{
		{name: "switch main", args: []string{"switch", "main"}, wantReason: "outside_supported_mutation_domain"},
		{name: "switch -c feat", args: []string{"switch", "-c", "feat"}, wantReason: "outside_supported_mutation_domain"},
		{name: "switch -cfeat", args: []string{"switch", "-cfeat"}, wantReason: "outside_supported_mutation_domain"},
		{name: "switch -- -f", args: []string{"switch", "--", "-f"}, wantReason: "outside_supported_mutation_domain"},
		{name: "checkout main", args: []string{"checkout", "main"}, wantReason: "outside_supported_mutation_domain"},
		{name: "checkout -q main", args: []string{"checkout", "-q", "main"}, wantReason: "outside_supported_mutation_domain"},
		{name: "checkout -bfix", args: []string{"checkout", "-bfix"}, wantReason: "outside_supported_mutation_domain"},
		{name: "checkout -- -f", args: []string{"checkout", "--", "-f"}, wantReason: "outside_supported_mutation_domain"},
		{name: "worktree remove -x", args: []string{"worktree", "remove", "-x", "/wt-b"}, wantReason: "unsupported_worktree_remove_options"},
		{name: "worktree remove -fx", args: []string{"worktree", "remove", "-fx", "/wt-b"}, wantReason: "unsupported_worktree_remove_options"},
		{name: "clean dry-run -n -fd .", args: []string{"clean", "-n", "-fd", "."}, wantReason: "unsupported_git_clean_options"},
		{name: "clean dry-run -fd -n .", args: []string{"clean", "-fd", "-n", "."}, wantReason: "unsupported_git_clean_options"},
		{name: "clean dry-run -fd . -n", args: []string{"clean", "-fd", ".", "-n"}, wantReason: "unsupported_git_clean_options"},
		{name: "clean dry-run -fdn .", args: []string{"clean", "-fdn", "."}, wantReason: "unsupported_git_clean_options"},
		{name: "clean --dry-run -fd .", args: []string{"clean", "--dry-run", "-fd", "."}, wantReason: "unsupported_git_clean_options"},
		{name: "clean without -f", args: []string{"clean", "-d", "."}, wantReason: "unsupported_git_clean_options"},
		{name: "clean -- -fd", args: []string{"clean", "--", "-fd"}, wantReason: "unsupported_git_clean_options"},
		{name: "clean conflicting -x -X", args: []string{"clean", "-fd", "-x", "-X", "."}, wantReason: "unsupported_git_clean_options"},
		{name: "clean interactive", args: []string{"clean", "-fd", "-i", "."}, wantReason: "unsupported_git_clean_options"},
	}
	for _, tc := range unsupportedGit {
		in := base
		in.Args = tc.args
		res := shelllex.ClassifyDestructiveCommand(in)
		if res.DetectionStatus != wire.DetectionUnsupported || res.ReasonCode != tc.wantReason {
			t.Errorf("%s: got %+v, want Unsupported(%s)", tc.name, res, tc.wantReason)
		}
	}

	for _, tc := range []struct {
		args       []string
		wantReason string
	}{
		{args: []string{"worktree", "remove", "--"}, wantReason: "ambiguous_worktree_target"},
		{args: []string{"worktree", "remove", "-ff"}, wantReason: "ambiguous_worktree_target"},
		{args: []string{"worktree", "remove", "-ff", "--", "/wt-b", "/repo/-wt"}, wantReason: "ambiguous_worktree_target"},
		{args: []string{"worktree", "remove", "--", "/unknown-wt"}, wantReason: "unknown_worktree_target"},
	} {
		in := base
		in.Args = tc.args
		res := shelllex.ClassifyDestructiveCommand(in)
		if res.DetectionStatus != wire.DetectionUnknown || res.ReasonCode != tc.wantReason {
			t.Errorf("args=%v: got %+v, want Unknown(%s)", tc.args, res, tc.wantReason)
		}
	}
}

func TestClassifyExecWrappersFailClosedAsComplexShell(t *testing.T) {
	base := shelllex.DestructiveCommandInput{
		Args:         []string{"git", "reset", "--hard"},
		Cwd:          "/repo",
		WorktreeRoot: "/repo",
	}
	for _, prog := range []string{
		"env",
		"/usr/bin/env",
		"sudo",
		"/usr/bin/sudo",
		"xargs",
		"/usr/bin/xargs",
		"nohup",
		"/usr/bin/nohup",
		"timeout",
		"/usr/bin/timeout",
		"nice",
		"/usr/bin/nice",
		"ionice",
		"/usr/bin/ionice",
		"stdbuf",
		"/usr/bin/stdbuf",
		"time",
		"/usr/bin/time",
	} {
		in := base
		in.Program = prog
		res := shelllex.ClassifyDestructiveCommand(in)
		if res.DetectionStatus != wire.DetectionUnknown || res.ReasonCode != "complex_shell" {
			t.Errorf("ClassifyDestructiveCommand(program=%q) = %+v, want Unknown(complex_shell)", prog, res)
		}
	}

	in := base
	in.Program = "/usr/bin/echo"
	in.Args = []string{"hello"}
	if res := shelllex.ClassifyDestructiveCommand(in); res.DetectionStatus != wire.DetectionUnsupported ||
		res.ReasonCode != "unsupported_tool" {
		t.Fatalf("echo = %+v, want Unsupported(unsupported_tool)", res)
	}
}
