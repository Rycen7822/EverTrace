package codex

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"

	"evertrace/edge/jsonscan"
	"evertrace/edge/shelllex"
	"evertrace/edge/wire"
)

type CodexLocalCommandPayload struct {
	Program string   `json:"program"`
	Args    []string `json:"args"`
	Cwd     string   `json:"cwd"`
}

func ParseCodexPretoolPayload(payload string) (CodexLocalCommandPayload, bool) {
	fields, err := jsonscan.DecodeUniqueJSONObject([]byte(payload))
	if err != nil || len(fields) != 3 {
		return CodexLocalCommandPayload{}, false
	}
	prog, ok := jsonscan.DecodeJSONStringExact(fields["program"])
	if !ok {
		return CodexLocalCommandPayload{}, false
	}
	args, ok := jsonscan.DecodeJSONStringSliceExact(fields["args"])
	if !ok {
		return CodexLocalCommandPayload{}, false
	}
	cwd, ok := jsonscan.DecodeJSONStringExact(fields["cwd"])
	if !ok {
		return CodexLocalCommandPayload{}, false
	}
	return CodexLocalCommandPayload{Program: prog, Args: args, Cwd: cwd}, true
}

func ClassifyCodexPretoolCandidate(payload, observedCwd string) wire.DestructiveClassification {
	cmd, ok := ParseCodexPretoolPayload(payload)
	if !ok {
		return wire.UnknownClassification(codexPayloadFingerprint(payload), "untyped_or_complex_host_payload")
	}
	if cmd.Cwd != observedCwd {
		return wire.UnknownClassification(codexPayloadFingerprint(payload), "host_cwd_mismatch")
	}
	prog, _ := shelllex.ProgramBasename(cmd.Program)
	var protectedPaths []wire.ProtectedPath
	if prog == "rm" || prog == "unlink" || prog == "rmdir" {
		for _, arg := range wire.ExtractPositionalArgs(cmd.Args) {
			if resolved, ok := wire.ResolvePath(cmd.Cwd, arg); ok {
				protectedPaths = append(protectedPaths, wire.ProtectedPath{
					Path: resolved,
					Kind: wire.ProtectedTracked,
				})
			}
		}
	}
	knownRoots := []string{cmd.Cwd}
	if prog == "git" && len(cmd.Args) >= 2 && cmd.Args[0] == "worktree" && cmd.Args[1] == "remove" {
		targets := wire.ExtractPositionalArgs(cmd.Args[2:])
		if len(targets) == 1 {
			if resolved, ok := wire.ResolvePath(cmd.Cwd, targets[0]); ok && !slices.Contains(knownRoots, resolved) {
				knownRoots = append(knownRoots, resolved)
			}
		}
	}
	return shelllex.ClassifyDestructiveCommand(shelllex.DestructiveCommandInput{
		Program:            cmd.Program,
		Args:               cmd.Args,
		Cwd:                cmd.Cwd,
		WorktreeRoot:       cmd.Cwd,
		KnownWorktreeRoots: knownRoots,
		ProtectedPaths:     protectedPaths,
	})
}

func codexPayloadFingerprint(payload string) string {
	h := sha256.New()
	h.Write([]byte("evertrace.recovery_untyped_payload.v1\x00"))
	h.Write([]byte(payload))
	return hex.EncodeToString(h.Sum(nil))
}
