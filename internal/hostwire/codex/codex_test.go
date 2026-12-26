package codex_test

import (
	"testing"

	"evertrace/internal/hostwire"
	"evertrace/internal/hostwire/codex"
)

func TestCodexDestructiveClassifier(t *testing.T) {
	base := codex.DestructiveCommandInput{
		Cwd:                "/repo",
		WorktreeRoot:       "/repo",
		KnownWorktreeRoots: []string{"/repo", "/wt-b"},
		ProtectedPaths: []hostwire.ProtectedPath{
			{Path: "/repo/a.go", Kind: hostwire.ProtectedTracked},
			{Path: "/repo/anchor.txt", Kind: hostwire.ProtectedAttemptAnchor},
		},
	}

	in := base
	in.Program, in.Args = "git", []string{"reset", "--hard"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != hostwire.DetectionMatched ||
		res.DestructiveClass != hostwire.ClassGitResetHard {
		t.Fatalf("git reset --hard = %+v", res)
	}

	in.Program, in.Args = "git", []string{"clean", "-fdx"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != hostwire.DetectionMatched ||
		res.UntrackedCaptureScope != hostwire.ScopeStandardAndIgnored {
		t.Fatalf("git clean -fdx = %+v", res)
	}

	in.Program, in.Args = "git", []string{"clean", "-fX"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != hostwire.DetectionMatched ||
		res.UntrackedCaptureScope != hostwire.ScopeIgnoredOnly {
		t.Fatalf("git clean -fX = %+v", res)
	}

	in.Program, in.Args = "git", []string{"-C", "/other", "reset", "--hard"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != hostwire.DetectionUnsupported {
		t.Fatalf("git -C = %+v", res)
	}

	in.Program, in.Args = "bash", []string{"-c", "git reset --hard"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != hostwire.DetectionUnknown ||
		res.ReasonCode != "complex_shell" {
		t.Fatalf("bash = %+v", res)
	}

	in.Program, in.Args = "rm", []string{"a.go", "anchor.txt"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != hostwire.DetectionUnknown ||
		res.ReasonCode != "mixed_destructive_classes" {
		t.Fatalf("mixed rm = %+v", res)
	}

	in.Program, in.Args = "rm", []string{"./a.go"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != hostwire.DetectionUnknown ||
		res.ReasonCode != "non_strict_file_target" {
		t.Fatalf("non-strict rm = %+v", res)
	}

	// Codex PreToolUse local command candidate classification.
	candPayload := `{"program":"git","args":["reset","--hard"],"cwd":"/repo"}`
	if res := codex.ClassifyCodexPretoolCandidate(candPayload, "/repo"); res.DetectionStatus != hostwire.DetectionMatched ||
		res.DestructiveClass != hostwire.ClassGitResetHard {
		t.Fatalf("ClassifyCodexPretoolCandidate = %+v", res)
	}
	if res := codex.ClassifyCodexPretoolCandidate(candPayload, "/other"); res.DetectionStatus != hostwire.DetectionUnknown ||
		res.ReasonCode != "host_cwd_mismatch" {
		t.Fatalf("ClassifyCodexPretoolCandidate mismatch = %+v", res)
	}
}
