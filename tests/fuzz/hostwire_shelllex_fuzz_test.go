package fuzz_test

import (
	"encoding/hex"
	"reflect"
	"slices"
	"strings"
	"testing"

	"evertrace/internal/hostwire"
	"evertrace/internal/hostwire/shelllex"
)

func FuzzHostwireShelllex(f *testing.F) {
	// Seed from fixtures (FTS5 quotes/operators/CJK + s04 cases).
	for _, s := range loadS04Inputs(f) {
		f.Add(s, "/repo", "/repo")
	}
	_, _, ftsInputs := loadProtectGoldenInputs(f)
	for _, s := range ftsInputs {
		f.Add(s, "/repo", "/repo")
	}

	bs40k := repeatBackslashes(40000)
	seeds := []struct {
		cmd  string
		cwd  string
		root string
	}{
		{"", "/repo", "/repo"},
		{"git reset --hard", "/repo", "/repo"},
		{"cd sub && git reset --hard", "/repo", "/repo"},
		{"cd sub && cd .. && rm a.rs", "/repo", "/repo"},
		{"rm -rf src && cargo test", "/repo", "/repo"},
		{"rm -r -f -- -dashfile", "/repo", "/repo"},
		{"rm 'foo bar.rs'; cargo test", "/repo", "/repo"},
		{"git reset --hard && cargo test 2>&1 | tail -n 20", "/repo", "/repo"},
		{"rm -rf src && echo $STATUS", "/repo", "/repo"},
		{"rm a.rs && rm b.rs && git clean -fdx", "/repo", "/repo"},
		{"git clean -fd && git clean -fX", "/repo", "/repo"},
		{"git checkout --force HEAD", "/repo", "/repo"},
		{"git switch --discard-changes main", "/repo", "/repo"},
		{"git restore --worktree .", "/repo", "/repo"},
		{"git worktree remove --force /wt-other && git reset --hard", "/repo", "/repo"},
		{"cd /repo && git reset --hard && cd /wt-other && git reset --hard", "/repo", "/repo"},
		{"rm /tmp/outside.txt", "/repo", "/repo"},
		{"echo $STATUS && git reset --hard", "/repo", "/repo"},
		{"false || git reset --hard", "/repo", "/repo"},
		{"git status | rm a.rs", "/repo", "/repo"},
		{`rm -rf "$TARGET"`, "/repo", "/repo"},
		{"rm -rf $(echo dist)", "/repo", "/repo"},
		{"rm -rf `echo dist`", "/repo", "/repo"},
		{"FOO=bar git reset --hard", "/repo", "/repo"},
		{"eval 'git reset --hard'", "/repo", "/repo"},
		{"sudo rm -rf src", "/repo", "/repo"},
		{"git reset --hard\ncargo test", "/repo", "/repo"},
		{"cd - && git reset --hard", "/repo", "/repo"},
		{"cd ~ && rm a.rs", "/repo", "/repo"},
		{"cd && rm a.rs", "/repo", "/repo"},
		{"rm 'unclosed", "/repo", "/repo"},
		{`rm "unclosed\`, "/repo", "/repo"},
		{`rm 'foo';; echo hi`, "/repo", "/repo"},
		{"rm a.rs # trailing comment", "/repo", "/repo"},
		{"rm a.rs#notcomment", "/repo", "/repo"},
		// Hostile inputs: 40k backslashes, nested quotes, oversized commands, malformed UTF-8, NULs, bad paths.
		{"rm -rf " + bs40k, "/repo", "/repo"},
		{`rm "` + bs40k + `"`, "/repo", "/repo"},
		{`rm "` + strings.Repeat(`\"`, 10000) + `"`, "/repo", "/repo"},
		{`rm '"'"'"'"'""''`, "/repo", "/repo"},
		{strings.Repeat("a", shelllex.MaxCommandBytes), "/repo", "/repo"},
		{strings.Repeat("a", shelllex.MaxCommandBytes+1), "/repo", "/repo"},
		{"\xff\xfe && git reset --hard", "/repo/\xff", "/repo"},
		{"rm \x00a.rs", "/repo\x00/sub", "/repo"},
		{"git reset --hard", "relative/cwd", "/repo"},
		{"git reset --hard", "", ""},
		{"git reset --hard", "/repo/../etc", "/repo//sub/"},
		{"unlink a.rs && rmdir sub", "/repo/sub", "/repo"},
		{"rm anchor.txt && rm artifact.txt", "/repo", "/repo"},
	}
	for _, s := range seeds {
		f.Add(s.cmd, s.cwd, s.root)
	}

	fixedProtected := []hostwire.ProtectedPath{
		{Path: "/repo/a.rs", Kind: hostwire.ProtectedTracked},
		{Path: "/repo/b.rs", Kind: hostwire.ProtectedTracked},
		{Path: "/repo/src/lib.rs", Kind: hostwire.ProtectedTracked},
		{Path: "/repo/src/main.rs", Kind: hostwire.ProtectedTracked},
		{Path: "/repo/foo bar.rs", Kind: hostwire.ProtectedTracked},
		{Path: "/repo/anchor.txt", Kind: hostwire.ProtectedAttemptAnchor},
		{Path: "/repo/artifact.txt", Kind: hostwire.ProtectedRegisteredArtifact},
	}
	fixedRoots := []string{"/repo", "/repo/nested", "/wt-other"}

	assertClassification := func(t *testing.T, label string, res hostwire.DestructiveClassification) {
		t.Helper()
		if len(res.CommandFingerprint) != 64 {
			t.Fatalf("%s: invalid fingerprint len=%d (%q)", label, len(res.CommandFingerprint), res.CommandFingerprint)
		}
		if _, err := hex.DecodeString(res.CommandFingerprint); err != nil {
			t.Fatalf("%s: non-hex fingerprint %q: %v", label, res.CommandFingerprint, err)
		}
		switch res.DetectionStatus {
		case hostwire.DetectionMatched:
			if res.DestructiveClass == "" || res.TargetWorktree == "" || res.UntrackedCaptureScope == "" {
				t.Fatalf("%s: incomplete matched classification: %+v", label, res)
			}
			if !slices.IsSorted(res.TargetPaths) {
				t.Fatalf("%s: TargetPaths not sorted: %v", label, res.TargetPaths)
			}
		case hostwire.DetectionUnknown, hostwire.DetectionUnsupported:
			if res.DestructiveClass != "" || res.TargetWorktree != "" || res.UntrackedCaptureScope != "" {
				t.Fatalf("%s: non-matched classification has matched fields: %+v", label, res)
			}
			if res.ReasonCode == "" {
				t.Fatalf("%s: empty ReasonCode on %s", label, res.DetectionStatus)
			}
		default:
			t.Fatalf("%s: unexpected DetectionStatus %q", label, res.DetectionStatus)
		}
	}

	f.Fuzz(func(t *testing.T, command string, cwd string, worktreeRoot string) {
		// 1. Budget check & 64 KiB boundary contract.
		budget := shelllex.CheckCommandBudget(command)
		if len(command) > shelllex.MaxCommandBytes {
			if budget != shelllex.BashInputExceedsClassifierBudget {
				t.Fatalf("len=%d > MaxCommandBytes got budget=%v", len(command), budget)
			}
		} else if budget != shelllex.BashInputClassifiable {
			t.Fatalf("len=%d <= MaxCommandBytes got budget=%v", len(command), budget)
		}

		// 2. Fingerprints are deterministic 64-char hex.
		fp1 := shelllex.ChainFingerprint(command, cwd)
		fp2 := shelllex.ChainFingerprint(command, cwd)
		if fp1 != fp2 || len(fp1) != 64 {
			t.Fatalf("ChainFingerprint unstable or bad len: %q vs %q", fp1, fp2)
		}
		pfp := shelllex.PayloadFingerprint(command)
		if len(pfp) != 64 {
			t.Fatalf("PayloadFingerprint bad len: %q", pfp)
		}

		// 3. SplitBashChain determinism on fixed valid cwd AND fuzzed cwd.
		segsFixed1 := shelllex.SplitBashChain(command, "/repo")
		segsFixed2 := shelllex.SplitBashChain(command, "/repo")
		if !reflect.DeepEqual(segsFixed1, segsFixed2) {
			t.Fatalf("SplitBashChain nondeterministic")
		}
		if len(command) > shelllex.MaxCommandBytes {
			if len(segsFixed1) != 1 || segsFixed1[0].Kind != shelllex.SegmentComplexShell || segsFixed1[0].Reason != "command_too_large" {
				t.Fatalf("oversized SplitBashChain got %+v", segsFixed1)
			}
		}
		_ = shelllex.SplitBashChain(command, cwd)

		// 4. ClassifyBashCommand with valid fixed context (exercises deep lex/merge/rm paths).
		fixedInput := shelllex.BashCommandInput{
			Command:            command,
			Cwd:                "/repo",
			WorktreeRoot:       "/repo",
			KnownWorktreeRoots: fixedRoots,
			ProtectedPaths:     fixedProtected,
		}
		resFixed1 := shelllex.ClassifyBashCommand(fixedInput)
		resFixed2 := shelllex.ClassifyBashCommand(fixedInput)
		if !reflect.DeepEqual(resFixed1, resFixed2) {
			t.Fatalf("ClassifyBashCommand nondeterministic")
		}
		assertClassification(t, "fixed", resFixed1)
		if len(command) > shelllex.MaxCommandBytes {
			if resFixed1.DetectionStatus != hostwire.DetectionUnknown || resFixed1.ReasonCode != "command_too_large" {
				t.Fatalf("oversized ClassifyBashCommand got %+v", resFixed1)
			}
		}

		// 5. ClassifyBashCommand with fuzzed cwd and worktreeRoot.
		fuzzRes := shelllex.ClassifyBashCommand(shelllex.BashCommandInput{
			Command:            command,
			Cwd:                cwd,
			WorktreeRoot:       worktreeRoot,
			KnownWorktreeRoots: append(slices.Clone(fixedRoots), worktreeRoot),
			ProtectedPaths:     fixedProtected,
		})
		assertClassification(t, "fuzzed-paths", fuzzRes)

		// 6. ClassifyBashPretoolCommand (both matching and mismatching envelope cwd).
		preMatch := shelllex.ClassifyBashPretoolCommand(fp1, command, "/repo", true, "/repo")
		assertClassification(t, "pretool-match", preMatch)
		preFuzz := shelllex.ClassifyBashPretoolCommand(fp1, command, cwd, true, worktreeRoot)
		assertClassification(t, "pretool-fuzz", preFuzz)
		preNoEnv := shelllex.ClassifyBashPretoolCommand(fp1, command, "", false, cwd)
		assertClassification(t, "pretool-noenv", preNoEnv)

		// 7. Target extraction & worktree scope resolution (Matched / NotAdmitted / Probe).
		_ = shelllex.ExtractMatchedSegmentTargets(command, "/repo", fixedRoots)
		_ = shelllex.ExtractMatchedSegmentTargets(command, cwd, fixedRoots)

		activeRoots := append(slices.Clone(fixedRoots), worktreeRoot)
		if wt, ok := shelllex.ResolveActiveWorktreeForPath(cwd, activeRoots); ok && wt == "" {
			t.Fatalf("ResolveActiveWorktreeForPath returned ok=true with empty root")
		}

		dec1 := shelllex.ResolveShellChainWorktree(command, "/repo", "/repo", fixedRoots, nil)
		dec2 := shelllex.ResolveShellChainWorktree(command, cwd, worktreeRoot, activeRoots, func(p string) (string, bool) {
			return hostwire.NormalizeAbsolutePath(p)
		})
		for _, dec := range []shelllex.WorktreeDecision{dec1, dec2} {
			switch dec.Outcome {
			case shelllex.OutcomeMatched:
				if dec.WorktreeRoot == "" {
					t.Fatalf("OutcomeMatched with empty WorktreeRoot: %+v", dec)
				}
			case shelllex.OutcomeNotAdmitted, shelllex.OutcomeProbe:
				if dec.WorktreeRoot != "" {
					t.Fatalf("%v should have empty WorktreeRoot: %+v", dec.Outcome, dec)
				}
			default:
				t.Fatalf("unexpected WorktreeOutcome: %v", dec.Outcome)
			}
		}

		// 8. MergeMatchedHits edge check (single & mismatched worktree hits).
		if resFixed1.DetectionStatus == hostwire.DetectionMatched {
			merged := shelllex.MergeMatchedHits(fp1, []hostwire.DestructiveClassification{resFixed1})
			assertClassification(t, "merge-self", merged)
		}
	})
}
