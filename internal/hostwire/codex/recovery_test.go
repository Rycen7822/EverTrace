package codex_test

import (
	"slices"
	"testing"

	"evertrace/internal/hostwire/codex"
)

func TestClassifyRemoveEndOfOptionsAndCombinedFlags(t *testing.T) {
	base := codex.DestructiveCommandInput{
		Program:      "rm",
		Cwd:          "/repo",
		WorktreeRoot: "/repo",
		ProtectedPaths: []codex.ProtectedPath{
			{Path: "/repo/a.txt", Kind: codex.ProtectedTracked},
			{Path: "/repo/-f", Kind: codex.ProtectedTracked},
			{Path: "/repo/-secret.txt", Kind: codex.ProtectedTracked},
			{Path: "/repo/--", Kind: codex.ProtectedTracked},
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
		res := codex.ClassifyDestructiveCommand(in)
		if res.DetectionStatus != codex.DetectionMatched ||
			res.DestructiveClass != codex.ClassTrackedFileRemove ||
			!slices.Equal(res.TargetPaths, tc.wantTargets) {
			t.Errorf("%s: got %+v, want Matched(%v)", tc.name, res, tc.wantTargets)
		}
	}

	// Missing targets after options or -- remain unsupported (missing_file_target).
	for _, args := range [][]string{{"--"}, {"-fd"}, {"-fv", "--"}} {
		in := base
		in.Args = args
		res := codex.ClassifyDestructiveCommand(in)
		if res.DetectionStatus != codex.DetectionUnsupported || res.ReasonCode != "missing_file_target" {
			t.Errorf("args=%v: got %+v, want Unsupported(missing_file_target)", args, res)
		}
	}

	// Unsupported options (including recursive -rf, which shelllex handles separately) remain unsupported_remove_options.
	for _, args := range [][]string{
		{"-rf", "a.txt"},
		{"-z", "a.txt"},
		{"--unknown", "a.txt"},
		{"-", "a.txt"},
	} {
		in := base
		in.Args = args
		res := codex.ClassifyDestructiveCommand(in)
		if res.DetectionStatus != codex.DetectionUnsupported || res.ReasonCode != "unsupported_remove_options" {
			t.Errorf("args=%v: got %+v, want Unsupported(unsupported_remove_options)", args, res)
		}
	}

	// Unsafe targets after -- still fail closed as Unknown.
	in := base
	in.Args = []string{"--", "../a.txt"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != codex.DetectionUnknown || res.ReasonCode != "non_strict_file_target" {
		t.Fatalf("parent segment after -- = %+v, want Unknown(non_strict_file_target)", res)
	}
	in.Args = []string{"--", "-*.txt"}
	if res := codex.ClassifyDestructiveCommand(in); res.DetectionStatus != codex.DetectionUnknown || res.ReasonCode != "dynamic_file_target" {
		t.Fatalf("glob after -- = %+v, want Unknown(dynamic_file_target)", res)
	}

	// ClassifyCodexPretoolCandidate also honors -- and combined non-recursive flags.
	for _, payload := range []string{
		`{"program":"rm","args":["--","-f"],"cwd":"/repo"}`,
		`{"program":"rm","args":["--","-secret.txt"],"cwd":"/repo"}`,
		`{"program":"rm","args":["-fd","a.txt"],"cwd":"/repo"}`,
		`{"program":"rm","args":["-fv","a.txt"],"cwd":"/repo"}`,
	} {
		res := codex.ClassifyCodexPretoolCandidate(payload, "/repo")
		if res.DetectionStatus != codex.DetectionMatched || res.DestructiveClass != codex.ClassTrackedFileRemove {
			t.Errorf("ClassifyCodexPretoolCandidate(%s) = %+v, want Matched(tracked_file_remove)", payload, res)
		}
	}
}
