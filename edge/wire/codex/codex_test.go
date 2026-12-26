package codex_test

import (
	"testing"

	"evertrace/edge/shelllex"
	"evertrace/edge/wire"
	"evertrace/edge/wire/codex"
)

func TestCodexDestructiveClassifier(t *testing.T) {
	base := shelllex.DestructiveCommandInput{
		Cwd:                "/repo",
		WorktreeRoot:       "/repo",
		KnownWorktreeRoots: []string{"/repo", "/wt-b"},
		ProtectedPaths: []wire.ProtectedPath{
			{Path: "/repo/a.go", Kind: wire.ProtectedTracked},
			{Path: "/repo/anchor.txt", Kind: wire.ProtectedAttemptAnchor},
		},
	}

	in := base
	in.Program, in.Args = "git", []string{"reset", "--hard"}
	if res := shelllex.ClassifyDestructiveCommand(in); res.DetectionStatus != wire.DetectionMatched ||
		res.DestructiveClass != wire.ClassGitResetHard {
		t.Fatalf("git reset --hard = %+v", res)
	}

	in.Program, in.Args = "git", []string{"clean", "-fdx"}
	if res := shelllex.ClassifyDestructiveCommand(in); res.DetectionStatus != wire.DetectionMatched ||
		res.UntrackedCaptureScope != wire.ScopeStandardAndIgnored {
		t.Fatalf("git clean -fdx = %+v", res)
	}

	in.Program, in.Args = "git", []string{"clean", "-fX"}
	if res := shelllex.ClassifyDestructiveCommand(in); res.DetectionStatus != wire.DetectionMatched ||
		res.UntrackedCaptureScope != wire.ScopeIgnoredOnly {
		t.Fatalf("git clean -fX = %+v", res)
	}

	in.Program, in.Args = "git", []string{"-C", "/other", "reset", "--hard"}
	if res := shelllex.ClassifyDestructiveCommand(in); res.DetectionStatus != wire.DetectionUnsupported {
		t.Fatalf("git -C = %+v", res)
	}

	in.Program, in.Args = "bash", []string{"-c", "git reset --hard"}
	if res := shelllex.ClassifyDestructiveCommand(in); res.DetectionStatus != wire.DetectionUnknown ||
		res.ReasonCode != "complex_shell" {
		t.Fatalf("bash = %+v", res)
	}

	in.Program, in.Args = "rm", []string{"a.go", "anchor.txt"}
	if res := shelllex.ClassifyDestructiveCommand(in); res.DetectionStatus != wire.DetectionUnknown ||
		res.ReasonCode != "mixed_destructive_classes" {
		t.Fatalf("mixed rm = %+v", res)
	}

	in.Program, in.Args = "rm", []string{"./a.go"}
	if res := shelllex.ClassifyDestructiveCommand(in); res.DetectionStatus != wire.DetectionUnknown ||
		res.ReasonCode != "non_strict_file_target" {
		t.Fatalf("non-strict rm = %+v", res)
	}

	candPayload := `{"program":"git","args":["reset","--hard"],"cwd":"/repo"}`
	if res := codex.ClassifyCodexPretoolCandidate(candPayload, "/repo"); res.DetectionStatus != wire.DetectionMatched ||
		res.DestructiveClass != wire.ClassGitResetHard {
		t.Fatalf("ClassifyCodexPretoolCandidate = %+v", res)
	}
	if res := codex.ClassifyCodexPretoolCandidate(candPayload, "/other"); res.DetectionStatus != wire.DetectionUnknown ||
		res.ReasonCode != "host_cwd_mismatch" {
		t.Fatalf("ClassifyCodexPretoolCandidate mismatch = %+v", res)
	}
	for _, payload := range []string{
		`{"program":"rm","args":["--","-f"],"cwd":"/repo"}`,
		`{"program":"rm","args":["--","-secret.txt"],"cwd":"/repo"}`,
		`{"program":"rm","args":["-fd","a.txt"],"cwd":"/repo"}`,
		`{"program":"rm","args":["-fv","a.txt"],"cwd":"/repo"}`,
	} {
		res := codex.ClassifyCodexPretoolCandidate(payload, "/repo")
		if res.DetectionStatus != wire.DetectionMatched || res.DestructiveClass != wire.ClassTrackedFileRemove {
			t.Errorf("ClassifyCodexPretoolCandidate(%s) = %+v, want Matched(tracked_file_remove)", payload, res)
		}
	}
	pretoolCases := []struct {
		payload   string
		wantClass wire.DestructiveClass
	}{
		{`{"program":"git","args":["switch","-f","main"],"cwd":"/repo"}`, wire.ClassGitSwitchDiscardChanges},
		{`{"program":"git","args":["switch","--force","main"],"cwd":"/repo"}`, wire.ClassGitSwitchDiscardChanges},
		{`{"program":"git","args":["checkout","-qf","main"],"cwd":"/repo"}`, wire.ClassGitCheckoutForce},
		{`{"program":"git","args":["worktree","remove","-ff","/wt-b"],"cwd":"/repo"}`, wire.ClassGitWorktreeRemove},
		{`{"program":"git","args":["worktree","remove","--","/wt-b"],"cwd":"/repo"}`, wire.ClassGitWorktreeRemove},
		{`{"program":"git","args":["worktree","remove","-ff","--","-wt"],"cwd":"/repo"}`, wire.ClassGitWorktreeRemove},
		{`{"program":"git","args":["clean","-fd","."],"cwd":"/repo"}`, wire.ClassGitClean},
		{`{"program":"git","args":["clean","-fd","--","."],"cwd":"/repo"}`, wire.ClassGitClean},
	}
	for _, tc := range pretoolCases {
		res := codex.ClassifyCodexPretoolCandidate(tc.payload, "/repo")
		if res.DetectionStatus != wire.DetectionMatched || res.DestructiveClass != tc.wantClass {
			t.Errorf("ClassifyCodexPretoolCandidate(%s) = %+v, want Matched(%s)", tc.payload, res, tc.wantClass)
		}
	}
	for _, prog := range []string{"env", "/usr/bin/env", "sudo", "bash", "/usr/bin/time"} {
		payload := `{"program":"` + prog + `","args":["git","reset","--hard"],"cwd":"/repo"}`
		pre := codex.ClassifyCodexPretoolCandidate(payload, "/repo")
		if pre.DetectionStatus != wire.DetectionUnknown || pre.ReasonCode != "complex_shell" {
			t.Errorf("ClassifyCodexPretoolCandidate(program=%q) = %+v, want Unknown(complex_shell)", prog, pre)
		}
	}
}
