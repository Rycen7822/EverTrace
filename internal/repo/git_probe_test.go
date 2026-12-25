package repo

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func runGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Probe",
		"GIT_AUTHOR_EMAIL=probe@example.invalid",
		"GIT_COMMITTER_NAME=Probe",
		"GIT_COMMITTER_EMAIL=probe@example.invalid",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func makePrivateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod temp dir: %v", err)
	}
	return dir
}

func mustOid(t *testing.T, ch string) GitOid {
	t.Helper()
	oid, err := ParseGitOid(strings.Repeat(ch, 40))
	if err != nil {
		t.Fatalf("ParseGitOid: %v", err)
	}
	return oid
}

func TestArgvAuditOnlyAllowlistedReadOnly16Ops(t *testing.T) {
	allowedSubcommands := []string{
		"rev-parse", "status", "merge-base", "cat-file", "diff", "ls-files", "ls-tree",
	}
	forbidden := []string{
		"add", "am", "apply", "bisect", "branch", "checkout", "cherry-pick",
		"clean", "clone", "commit", "fetch", "gc", "init", "merge", "mv",
		"prune", "pull", "push", "rebase", "reflog", "remote", "remove",
		"repair", "reset", "restore", "revert", "rm", "stash", "submodule",
		"switch", "tag", "update-ref", "write-tree", "hash-object", "config-set",
	}
	validPath, err := ParseValidatedRelativeGitPath("tracked.txt")
	if err != nil {
		t.Fatalf("ParseValidatedRelativeGitPath: %v", err)
	}
	ops := []GitProbeOp{
		{Kind: OpRevParseIdentity},
		{Kind: OpRevParseAdminDirs},
		{Kind: OpStatusPorcelainV2Branch},
		{Kind: OpStatusPorcelainV2},
		{Kind: OpMergeBase, Previous: mustOid(t, "a"), Current: mustOid(t, "b")},
		{Kind: OpMergeBaseIsAncestor, Ancestor: mustOid(t, "a"), Descendant: mustOid(t, "b")},
		{Kind: OpCatFileBatchCheck, Oid: mustOid(t, "e")},
		{Kind: OpDiffRawRange, Base: mustOid(t, "c"), Tip: mustOid(t, "d")},
		{Kind: OpLsFilesStage},
		{Kind: OpLsFilesStagePath, Path: validPath},
		{Kind: OpLsTreeHeadPath, Path: validPath},
		{Kind: OpLsFilesOthersStandard},
		{Kind: OpLsFilesOthersIncludingIgnored},
		{Kind: OpLsFilesOthersIgnoredOnly},
		{Kind: OpDiffBinary},
		{Kind: OpDiffCachedBinary},
	}
	if len(ops) != 16 {
		t.Fatalf("expected exactly 16 closed probe ops, got %d", len(ops))
	}

	seenKinds := make(map[GitProbeOpKind]struct{}, len(ops))
	for _, op := range ops {
		seenKinds[op.Kind] = struct{}{}
		argv, err := op.Argv()
		if err != nil {
			t.Fatalf("op %d Argv() failed: %v", op.Kind, err)
		}
		if len(argv) < 2 || argv[0] != "--no-pager" {
			t.Fatalf("op %d missing --no-pager prefix: %v", op.Kind, argv)
		}
		sub := argv[1]
		if !slices.Contains(allowedSubcommands, sub) {
			t.Fatalf("op %d uses non-allowlisted subcommand %q: %v", op.Kind, sub, argv)
		}
		for _, arg := range argv {
			if slices.Contains(forbidden, arg) {
				t.Fatalf("op %d contains forbidden mutating arg %q: %v", op.Kind, arg, argv)
			}
		}
		switch sub {
		case "status":
			if !slices.Contains(argv, "--porcelain=v2") {
				t.Fatalf("status op missing --porcelain=v2: %v", argv)
			}
		case "diff":
			if !slices.Contains(argv, "--no-ext-diff") || !slices.Contains(argv, "--no-textconv") {
				t.Fatalf("diff op must enforce --no-ext-diff --no-textconv: %v", argv)
			}
			if !slices.Contains(argv, "--raw") && !slices.Contains(argv, "--binary") {
				t.Fatalf("diff op must be --raw or --binary: %v", argv)
			}
		case "cat-file":
			want := []string{"--no-pager", "cat-file", "--batch-check"}
			if !slices.Equal(argv, want) {
				t.Fatalf("cat-file argv mismatch: got %v want %v", argv, want)
			}
			if string(op.stdinBytes()) != mustOid(t, "e").String()+"\n" {
				t.Fatalf("cat-file must pass single OID over stdin")
			}
		}
	}
	if len(seenKinds) != 16 {
		t.Fatalf("expected 16 distinct op kinds, got %d", len(seenKinds))
	}
}

func TestHermeticGitEnvComplete(t *testing.T) {
	env := HermeticGitEnv()
	required := []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_SYSTEM=/dev/null",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_PAGER=cat",
		"HOME=/nonexistent",
		"PAGER=cat",
		"LC_ALL=C",
		"PATH=/usr/bin:/bin",
		"XDG_CONFIG_HOME=/nonexistent",
	}
	if len(env) != len(required) {
		t.Fatalf("expected %d hermetic env vars, got %d: %v", len(required), len(env), env)
	}
	for _, want := range required {
		if !slices.Contains(env, want) {
			t.Fatalf("missing required hermetic env var %q in %v", want, env)
		}
	}
}

func TestGitOidAndRelativePathRejectInjection(t *testing.T) {
	if _, err := ParseGitOid(strings.Repeat("a", 40)); err != nil {
		t.Fatalf("valid sha1 rejected: %v", err)
	}
	if _, err := ParseGitOid(strings.Repeat("0123456789abcdef", 4)); err != nil {
		t.Fatalf("valid sha256 rejected: %v", err)
	}
	for _, bad := range []string{
		"--upload-pack=evil",
		strings.Repeat("A", 40),
		strings.Repeat("g", 40),
		strings.Repeat("a", 39),
		strings.Repeat("a", 63),
		"",
	} {
		if _, err := ParseGitOid(bad); err == nil {
			t.Fatalf("expected GitOid rejection for %q", bad)
		}
	}

	if _, err := ParseValidatedRelativeGitPath("dir/file.go"); err != nil {
		t.Fatalf("valid path rejected: %v", err)
	}
	for _, bad := range []string{
		"",
		"/abs/path",
		"../escape",
		"dir/../escape",
		".",
		".git",
		".git/config",
		"sub/.git/config",
		"a//b",
		"a/",
		"bad\nname",
		"bad\x00name",
	} {
		if _, err := ParseValidatedRelativeGitPath(bad); err == nil {
			t.Fatalf("expected ValidatedRelativeGitPath rejection for %q", bad)
		}
	}
}

func TestMergeBaseExit128NeverMapsToNotAncestor(t *testing.T) {
	st, cerr := classifyMergeBaseOutput(commandOutput{code: 0, hasCode: true})
	if cerr != nil || st != StatusAncestor {
		t.Fatalf("exit 0: got (%v, %v), want (StatusAncestor, nil)", st, cerr)
	}
	st, cerr = classifyMergeBaseOutput(commandOutput{code: 1, hasCode: true})
	if cerr != nil || st != StatusNotAncestor {
		t.Fatalf("exit 1: got (%v, %v), want (StatusNotAncestor, nil)", st, cerr)
	}
	for _, tc := range []struct {
		name string
		out  commandOutput
		want ProbeUnavailableReason
	}{
		{"exit128", commandOutput{code: 128, hasCode: true}, ReasonCorruptAdminMetadata},
		{"exit2", commandOutput{code: 2, hasCode: true}, ReasonCorruptAdminMetadata},
		{"noCode", commandOutput{hasCode: false}, ReasonCorruptAdminMetadata},
		{"timeout", commandOutput{code: 0, hasCode: true, timedOut: true}, ReasonTimeout},
		{"truncated", commandOutput{code: 0, hasCode: true, truncated: true}, ReasonOutputLimitExceeded},
	} {
		st, cerr := classifyMergeBaseOutput(tc.out)
		if cerr == nil || cerr.Reason != tc.want || st == StatusNotAncestor {
			t.Fatalf("%s: got (%v, %v), want error(%s) and NEVER StatusNotAncestor", tc.name, st, cerr, tc.want)
		}
	}

	// Real git repository test for exit 0, exit 1, and exit 128 (missing/unknown OID).
	dir := makePrivateTempDir(t)
	repoDir := filepath.Join(dir, "repo")
	if err := os.Mkdir(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "init", "-q", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-q", "-m", "c1")
	c1, _ := ParseGitOid(runGit(t, repoDir, "rev-parse", "HEAD"))

	if err := os.WriteFile(filepath.Join(repoDir, "a.txt"), []byte("two\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-q", "-m", "c2")
	c2, _ := ParseGitOid(runGit(t, repoDir, "rev-parse", "HEAD"))

	ctx := context.Background()
	lim := DefaultProbeLimits()
	got, err := ProbeIsAncestor(ctx, repoDir, c1, c2, lim)
	if err != nil || got != StatusAncestor {
		t.Fatalf("c1 ancestor of c2: got (%v, %v)", got, err)
	}
	got, err = ProbeIsAncestor(ctx, repoDir, c2, c1, lim)
	if err != nil || got != StatusNotAncestor {
		t.Fatalf("c2 not ancestor of c1: got (%v, %v)", got, err)
	}
	// Missing OID triggers git exit 128 -> MUST return error, NEVER StatusNotAncestor!
	missingOid := mustOid(t, "f")
	got, err = ProbeIsAncestor(ctx, repoDir, missingOid, c2, lim)
	if err == nil || !errors.Is(err, ErrProbeUnavailable) || got == StatusNotAncestor {
		t.Fatalf("missing OID (exit 128) must fail closed as error, got (%v, %v)", got, err)
	}
}

func TestBatchCheckParsingFailsClosed(t *testing.T) {
	queried := mustOid(t, "a")
	foreign := mustOid(t, "b")

	if p, ok := parseBatchCheckPresence([]byte(queried.String()+" missing\n"), queried); !ok || p != batchMissing {
		t.Fatalf("expected missing, got (%v, %v)", p, ok)
	}
	if p, ok := parseBatchCheckPresence([]byte(queried.String()+" commit 231\n"), queried); !ok || p != batchCommit {
		t.Fatalf("expected commit, got (%v, %v)", p, ok)
	}
	if p, ok := parseBatchCheckPresence([]byte(queried.String()+" tag 184\n"), queried); !ok || p != batchNonCommit {
		t.Fatalf("expected non-commit, got (%v, %v)", p, ok)
	}
	for _, malformed := range [][]byte{
		[]byte(foreign.String() + " missing\n"),
		[]byte(queried.String() + " missing extra\n"),
		[]byte(queried.String() + " commit\n"),
		[]byte(queried.String() + " commit abc\n"),
		[]byte(queried.String() + " commit 12 trailing\n"),
		[]byte(queried.String() + " commit 1\n" + queried.String() + " commit 2\n"),
		[]byte(""),
		{0xff, 0xfe, '\n'},
	} {
		if _, ok := parseBatchCheckPresence(malformed, queried); ok {
			t.Fatalf("expected malformed rejection for %q", malformed)
		}
	}
}

func TestRemoteFingerprintsFailClosedOnPasswordsAndNormalizePorts(t *testing.T) {
	for _, cred := range []string{
		"https://user:secret@example.com/repo",
		"https://user:secret@example.com/org/repo.git",
		"https://user:@example.com/org/repo.git",
		"user:secret@example.com:org/repo.git",
		"user:p/ass@github.com:org/repo.git",
		"user:p/a/s@github.com:org/repo@v2.git",
		"user:p@ss/word@github.com:org/repo.git",
		"alice@corp:p/ass@github.com:org/repo.git",
		"user:@github.com:org/repo.git",
		"https://example.com/bad\nline",
		"not a url with spaces",
	} {
		if norm, ok := NormalizeRemoteLocator(cred); ok || norm != "" {
			t.Fatalf("NormalizeRemoteLocator must fail closed for %q, got (%q, %v)", cred, norm, ok)
		}
		fp, err := RemoteFingerprint(cred)
		if err == nil || fp != "" {
			t.Fatalf("expected fail-closed error for %q, got (%q, %v)", cred, fp, err)
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "p/ass") || strings.Contains(err.Error(), "example.com") {
			t.Fatalf("error leaked sensitive remote input: %v", err)
		}
	}

	scp, err := RemoteFingerprint("git@Example.COM:org/repo.git")
	if err != nil || !ValidRemoteFingerprint(scp) {
		t.Fatalf("scp fingerprint failed: (%q, %v)", scp, err)
	}
	sshURL, err := RemoteFingerprint("ssh://example.com/org/repo.git")
	if err != nil || scp != sshURL {
		t.Fatalf("SCP must match ssh:// URL: %q vs %q (%v)", scp, sshURL, err)
	}
	if strings.Contains(scp, "example.com") {
		t.Fatalf("fingerprint leaked host: %q", scp)
	}
	for _, tc := range []struct {
		raw  string
		want string
	}{
		{"git@example.com:org/repo@v2.git", "ssh://example.com/org/repo@v2.git"},
		{"git@example.com:org/a:b.git", "ssh://example.com/org/a:b.git"},
		{"/abs/repo/", "file:///abs/repo"},
		{"/abs/repo///", "file:///abs/repo"},
		{"file:///abs/repo/", "file:///abs/repo"},
		{"/", "file:///"},
	} {
		got, ok := NormalizeRemoteLocator(tc.raw)
		if !ok || got != tc.want {
			t.Fatalf("NormalizeRemoteLocator(%q) = (%q, %v), want (%q, true)", tc.raw, got, ok, tc.want)
		}
	}

	httpsDefaultPort, err := RemoteFingerprint("https://user@Example.COM:443/org/repo.git/")
	if err != nil {
		t.Fatalf("https:443 failed: %v", err)
	}
	httpsPlain, err := RemoteFingerprint("https://example.com/org/repo.git")
	if err != nil || httpsDefaultPort != httpsPlain {
		t.Fatalf("https:443 must strip default port: %q vs %q", httpsDefaultPort, httpsPlain)
	}
	httpsCustomPort, err := RemoteFingerprint("https://user@Example.COM:8443/org/repo.git/")
	if err != nil || httpsCustomPort == httpsPlain {
		t.Fatalf("https:8443 must preserve port: %q vs %q", httpsCustomPort, httpsPlain)
	}
	sshPort22, err := RemoteFingerprint("ssh://git@example.com:22/org/repo.git")
	if err != nil || sshPort22 == sshURL {
		t.Fatalf("ssh:22 must preserve port for Rust url::Url parity: %q vs %q", sshPort22, sshURL)
	}
	localFP, err := RemoteFingerprint("/srv/repos/a.git")
	if err != nil || !ValidRemoteFingerprint(localFP) {
		t.Fatalf("local path fingerprint failed: (%q, %v)", localFP, err)
	}
	localSlashFP, err := RemoteFingerprint("/srv/repos/a.git/")
	if err != nil || localSlashFP != localFP {
		t.Fatalf("local trailing slash must match bare path: %q vs %q (%v)", localSlashFP, localFP, err)
	}
	fileSlashFP, err := RemoteFingerprint("file:///srv/repos/a.git/")
	if err != nil || fileSlashFP != localSlashFP {
		t.Fatalf("file:/// trailing slash must match /abs/path/: %q vs %q (%v)", fileSlashFP, localSlashFP, err)
	}
}

func TestWorkspaceLocationAndProbeIdentitySeparatePlainUnbornBareCorrupt(t *testing.T) {
	temp := makePrivateTempDir(t)
	plain := filepath.Join(temp, "plain")
	nested := filepath.Join(plain, "nested")
	if err := os.MkdirAll(filepath.Join(nested, "objects"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Fake HEAD + objects (no refs) must still be NonGit.
	if err := os.WriteFile(filepath.Join(nested, "HEAD"), []byte("ordinary application data\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	lim := DefaultProbeLimits()
	refs := []string{"session_import_preflight:test"}

	hasSigns, err := WorkspaceHasGitSigns(ctx, nested)
	if err != nil || hasSigns {
		t.Fatalf("plain dir with fake HEAD+objects must not have git signs: (%v, %v)", hasSigns, err)
	}
	plainEv, err := ProbeRepositoryIdentity(ctx, nested, refs, 1, lim, nil)
	if err != nil || plainEv.UnavailableReason == nil || *plainEv.UnavailableReason != ReasonNonGit {
		t.Fatalf("expected NonGit for plain dir, got (%+v, %v)", plainEv.UnavailableReason, err)
	}

	// Unborn git repository.
	runGit(t, plain, "init", "-q", "--initial-branch=main")
	hasSigns, err = WorkspaceHasGitSigns(ctx, nested)
	if err != nil || !hasSigns {
		t.Fatalf("unborn repo should have git signs: (%v, %v)", hasSigns, err)
	}
	unborn, err := ProbeRepositoryIdentity(ctx, nested, refs, 1, lim, nil)
	if err != nil || unborn.UnavailableReason != nil || unborn.HeadOid != nil || unborn.CommonDirFilesystem == nil {
		t.Fatalf("unexpected unborn identity probe: %+v, err=%v", unborn, err)
	}
	if unborn.TrackedDiffDigest != nil || unborn.IndexDigest != nil || unborn.UntrackedManifestDigest != nil {
		t.Fatalf("identity-only probe must not read worktree content")
	}

	// Full probe of unborn repo should succeed with branch.oid (initial).
	unbornFull, err := ProbeRepository(ctx, nested, HostTrustTrusted, refs, 1, lim, nil, nil)
	if err != nil || unbornFull.UnavailableReason != nil || unbornFull.HeadOid != nil {
		t.Fatalf("full unborn probe failed: %+v, err=%v", unbornFull, err)
	}
	if unbornFull.TrackedDiffDigest == nil || unbornFull.IndexDigest == nil || unbornFull.UntrackedManifestDigest == nil {
		t.Fatalf("full unborn probe missing status digests")
	}

	// Corrupt .git pointer file.
	broken := filepath.Join(temp, "broken")
	if err := os.Mkdir(broken, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(broken, ".git"), []byte("not a git admin pointer\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WorkspaceHasGitSigns(ctx, broken); err == nil {
		t.Fatalf("expected error for corrupt .git pointer")
	}
	brokenEv, err := ProbeRepositoryIdentity(ctx, broken, refs, 1, lim, nil)
	if err != nil || brokenEv.UnavailableReason == nil || *brokenEv.UnavailableReason == ReasonNonGit {
		t.Fatalf("corrupt .git pointer must not be NonGit: %+v", brokenEv.UnavailableReason)
	}

	// Expired context -> Timeout.
	expiredCtx, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	if _, err := WorkspaceHasGitSigns(expiredCtx, nested); !errors.Is(err, ErrProbeUnavailable) {
		t.Fatalf("expected timeout error on expired ctx, got %v", err)
	}
	timeoutEv, err := ProbeRepositoryIdentity(expiredCtx, nested, refs, 1, lim, nil)
	if err != nil || timeoutEv.UnavailableReason == nil || *timeoutEv.UnavailableReason != ReasonTimeout {
		t.Fatalf("expected ReasonTimeout, got (%+v, %v)", timeoutEv.UnavailableReason, err)
	}

	// Bare repo: WorkspaceHasGitSigns == true, ProbeRepositoryIdentity != NonGit.
	bare := filepath.Join(temp, "bare")
	if err := os.Mkdir(bare, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, bare, "init", "-q", "--bare")
	hasSigns, err = WorkspaceHasGitSigns(ctx, bare)
	if err != nil || !hasSigns {
		t.Fatalf("bare repo must have git signs: (%v, %v)", hasSigns, err)
	}
	bareEv, err := ProbeRepositoryIdentity(ctx, bare, refs, 1, lim, nil)
	if err != nil || bareEv.UnavailableReason == nil || *bareEv.UnavailableReason == ReasonNonGit {
		t.Fatalf("bare repo probe must not classify as NonGit: %+v", bareEv.UnavailableReason)
	}
}

func TestPinnedDirImmuneToABADirectorySwap(t *testing.T) {
	base := makePrivateTempDir(t)
	root := filepath.Join(base, "worktree")
	displaced := filepath.Join(base, "pinned-a")
	replacement := filepath.Join(base, "replacement-b")

	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "init", "-q")
	if err := os.WriteFile(filepath.Join(root, "from-a"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	id, perr := filesystemIdentity(root)
	if perr != nil {
		t.Fatalf("filesystemIdentity: %v", perr)
	}
	pinned, err := OpenPinnedDir(root, id)
	if err != nil {
		t.Fatalf("OpenPinnedDir: %v", err)
	}
	defer pinned.Close()

	ctx := context.Background()
	lim := DefaultProbeLimits()
	first, err := ProbeRecoveryCapturePinned(ctx, pinned, lim, UntrackedStandard)
	if err != nil || !containsByteSlice(first.UntrackedPaths, []byte("from-a")) {
		t.Fatalf("expected from-a in first capture: %+v, err=%v", first, err)
	}

	// Swap directory at `root` with a brand-new git repo containing `from-b`.
	if err := os.Rename(root, displaced); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "init", "-q")
	if err := os.WriteFile(filepath.Join(root, "from-b"), []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}

	during, err := ProbeRecoveryCapturePinned(ctx, pinned, lim, UntrackedStandard)
	if err != nil {
		t.Fatalf("pinned capture during swap failed: %v", err)
	}
	if !containsByteSlice(during.UntrackedPaths, []byte("from-a")) || containsByteSlice(during.UntrackedPaths, []byte("from-b")) {
		t.Fatalf("pinned capture followed replaced directory! got %q", during.UntrackedPaths)
	}

	// ABA swap back.
	if err := os.Rename(root, replacement); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(displaced, root); err != nil {
		t.Fatal(err)
	}
	after, err := ProbeRecoveryCapturePinned(ctx, pinned, lim, UntrackedStandard)
	if err != nil || !containsByteSlice(after.UntrackedPaths, []byte("from-a")) || containsByteSlice(after.UntrackedPaths, []byte("from-b")) {
		t.Fatalf("pinned capture after ABA failed: %+v, err=%v", after, err)
	}

	// Wrong expected inode must be rejected.
	if _, err := OpenPinnedDir(root, FilesystemIdentity{Device: id.Device, Inode: id.Inode + 1}); err == nil {
		t.Fatalf("expected OpenPinnedDir to reject mismatched inode")
	}
}

func TestAffectedPathGitProofPathLocalAndDetectsTargetChange(t *testing.T) {
	root := filepath.Join(makePrivateTempDir(t), "repo")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "init", "-q", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(root, "target.txt"), []byte("target\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "other.txt"), []byte("other\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", ".")
	runGit(t, root, "commit", "-q", "-m", "base")

	id, perr := filesystemIdentity(root)
	if perr != nil {
		t.Fatal(perr)
	}
	pinned, err := OpenPinnedDir(root, id)
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()

	lim := DefaultProbeLimits()
	lim.MaxRecords = 1
	before, err := ProbeAffectedPathGitProofPinned(context.Background(), pinned, "target.txt", lim)
	if err != nil || before == nil {
		t.Fatalf("expected git proof, got (%+v, %v)", before, err)
	}

	// Unrelated commit does not disturb target.txt proof.
	if err := os.WriteFile(filepath.Join(root, "other.txt"), []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", "other.txt")
	runGit(t, root, "commit", "-q", "-m", "unrelated")
	afterUnrelated, err := ProbeAffectedPathGitProofPinned(context.Background(), pinned, "target.txt", lim)
	if err != nil || afterUnrelated == nil || *before != *afterUnrelated {
		t.Fatalf("unrelated commit changed target proof: before=%+v after=%+v err=%v", before, afterUnrelated, err)
	}

	// Staging target.txt changes index proof.
	if err := os.WriteFile(filepath.Join(root, "target.txt"), []byte("mutated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", "target.txt")
	afterTarget, err := ProbeAffectedPathGitProofPinned(context.Background(), pinned, "target.txt", lim)
	if err != nil || afterTarget == nil || *before == *afterTarget {
		t.Fatalf("staging target.txt must change proof")
	}
}

func TestProbeStatusHeadChangedAndDiskReaders(t *testing.T) {
	root := filepath.Join(makePrivateTempDir(t), "repo")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "init", "-q", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(root, "f.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", ".")
	runGit(t, root, "commit", "-q", "-m", "c1")
	runGit(t, root, "remote", "add", "origin", "git@Example.COM:org/repo.git")
	runGit(t, root, "remote", "add", "secret", "https://u:p@example.com/secret.git")
	runGit(t, root, "pack-refs", "--all")

	ev, err := ProbeRepository(context.Background(), root, HostTrustTrusted, []string{"probe:1"}, 100, DefaultProbeLimits(), nil, nil)
	if err != nil || ev.UnavailableReason != nil {
		t.Fatalf("probe failed: %+v, err=%v", ev, err)
	}
	wantOriginFP, _ := RemoteFingerprint("ssh://example.com/org/repo.git")
	if !slices.Equal(ev.RemoteFingerprints, []string{wantOriginFP}) {
		t.Fatalf("expected only credential-free origin fp, got %v", ev.RemoteFingerprints)
	}
	hasRemoteOmission := false
	for _, om := range ev.Omissions {
		if om.Field == ProbeFieldRemoteFingerprints {
			hasRemoteOmission = true
		}
	}
	if !hasRemoteOmission {
		t.Fatalf("expected RemoteFingerprints omission for dropped credentialed URL")
	}
	if len(ev.RefTips) == 0 {
		t.Fatalf("expected packed-refs to populate RefTips")
	}

	// Simulate mid-probe HEAD race: tamper evidence.HeadOid before running status check.
	staleOid := mustOid(t, "0")
	ev.HeadOid = &staleOid
	if err := probeStatusAndVerifyHead(context.Background(), root, DefaultProbeLimits(), &ev); !errors.Is(err, ErrHeadChanged) {
		t.Fatalf("expected ErrHeadChanged on HEAD mismatch, got %v", err)
	}
}

func containsByteSlice(list [][]byte, target []byte) bool {
	for _, item := range list {
		if string(item) == string(target) {
			return true
		}
	}
	return false
}

func TestGitOperationsPatchEquivalenceAndHermeticReadOnlyIsolation(t *testing.T) {
	var _ GitProbe = DefaultGitProbe{}
	var _ RepositoryReadAuthority = (*ReadAuthority)(nil)

	root := filepath.Join(makePrivateTempDir(t), "repo")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "init", "-q", "--initial-branch=main")
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("base\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", ".")
	runGit(t, root, "commit", "-q", "-m", "base")
	baseOid, _ := ParseGitOid(runGit(t, root, "rev-parse", "HEAD"))

	// Branch A and Branch B apply identical diff -> equal PatchEquivalence digest!
	runGit(t, root, "checkout", "-q", "-b", "branch-a")
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("base\nsame-change\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", ".")
	runGit(t, root, "commit", "-q", "-m", "change-a")
	tipA, _ := ParseGitOid(runGit(t, root, "rev-parse", "HEAD"))

	runGit(t, root, "checkout", "-q", "-b", "branch-b", baseOid.String())
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("base\nsame-change\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runGit(t, root, "add", ".")
	runGit(t, root, "commit", "-q", "-m", "change-b")
	tipB, _ := ParseGitOid(runGit(t, root, "rev-parse", "HEAD"))

	ctx := context.Background()
	lim := DefaultProbeLimits()
	ref, ok, err := ProbePatchEquivalence(ctx, root, baseOid, tipA, baseOid, tipB, lim)
	if err != nil || !ok || !strings.HasPrefix(ref, "patch:") {
		t.Fatalf("expected matching patch equivalence, got (%q, %v, %v)", ref, ok, err)
	}

	// Hostile process env (poisoned GIT_CONFIG_GLOBAL / GIT_PAGER) must not affect hermetic probe.
	t.Setenv("GIT_CONFIG_GLOBAL", "/does/not/exist/or/hostile")
	t.Setenv("GIT_PAGER", "/bin/false")
	t.Setenv("GIT_EXTERNAL_DIFF", "/bin/false")

	// Simulate in-progress rebase-merge, MERGE_HEAD, corrupt MERGE_HEAD, and FIFO MERGE_HEAD (no hang!).
	gitDir := filepath.Join(root, ".git")
	mergeHeadPath := filepath.Join(gitDir, "MERGE_HEAD")
	if err := os.WriteFile(mergeHeadPath, []byte(tipA.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, err := ProbeRepository(ctx, root, HostTrustTrusted, []string{"probe:merge"}, 100, lim, nil, nil)
	if err != nil || ev.GitOperation != GitOpMerge {
		t.Fatalf("expected GitOpMerge, got (%s, %v)", ev.GitOperation, err)
	}
	// Corrupt MERGE_HEAD degrades safely to GitOpOther.
	if err := os.WriteFile(mergeHeadPath, []byte("not-a-valid-oid\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev, err = ProbeRepository(ctx, root, HostTrustTrusted, []string{"probe:corrupt-merge"}, 101, lim, nil, nil)
	if err != nil || ev.GitOperation != GitOpOther {
		t.Fatalf("expected GitOpOther on corrupt MERGE_HEAD, got (%s, %v)", ev.GitOperation, err)
	}
	// FIFO at MERGE_HEAD must NOT hang (O_NONBLOCK) and degrades to GitOpOther.
	_ = os.Remove(mergeHeadPath)
	if err := exec.Command("mkfifo", mergeHeadPath).Run(); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	ev, err = ProbeRepository(ctx, root, HostTrustTrusted, []string{"probe:fifo-merge"}, 102, lim, nil, nil)
	_ = os.Remove(mergeHeadPath)
	if err != nil || ev.GitOperation != GitOpOther {
		t.Fatalf("expected GitOpOther without hanging on FIFO MERGE_HEAD, got (%s, %v)", ev.GitOperation, err)
	}

	// Verify no index.lock left behind.
	if _, err := os.Stat(filepath.Join(gitDir, "index.lock")); !os.IsNotExist(err) {
		t.Fatalf("read-only git probe must never create .git/index.lock")
	}
}

func TestReadCoreConfigOnDiskHandlesQuotesCommentsAndSections(t *testing.T) {
	dir := makePrivateTempDir(t)
	cfgPath := filepath.Join(dir, "config")
	content := strings.Join([]string{
		"[other]",
		"\tbare = true",
		"\tworktree = /wrong/section",
		"[core \"subsection\"]",
		"\tworktree = /wrong/subsection",
		"[CORE] # comment after header",
		"\tbare = false ; inline comment",
		"\tworktree = \"/tmp/dir #1; semi/sub\" # trailing comment",
		"[remote \"origin\"]",
		"\tworktree = /wrong/after",
	}, "\n") + "\n"
	if err := os.WriteFile(cfgPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := readCoreConfigOnDisk(dir, DefaultProbeLimits())
	if cfg.bare {
		t.Fatalf("expected bare=false, got true")
	}
	if cfg.worktree != "/tmp/dir #1; semi/sub" {
		t.Fatalf("unexpected core.worktree: got %q", cfg.worktree)
	}
}

func TestReadWorktreesResolvesCoreWorktreeForSubmoduleAndSeparateGitDir(t *testing.T) {
	ctx := context.Background()
	lim := DefaultProbeLimits()

	openPinned := func(t *testing.T, dir string) *PinnedDir {
		t.Helper()
		id, perr := filesystemIdentity(dir)
		if perr != nil {
			t.Fatalf("filesystemIdentity(%s): %v", dir, perr)
		}
		p, err := OpenPinnedDir(dir, id)
		if err != nil {
			t.Fatalf("OpenPinnedDir(%s): %v", dir, err)
		}
		t.Cleanup(func() { _ = p.Close() })
		return p
	}

	t.Run("submodule_relative_core_worktree", func(t *testing.T) {
		base := makePrivateTempDir(t)
		srcSub := filepath.Join(base, "src-sub")
		superDir := filepath.Join(base, "super")
		subWT := filepath.Join(base, "sub-wt")
		for _, d := range []string{srcSub, superDir} {
			if err := os.Mkdir(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}

		runGit(t, srcSub, "init", "-q", "--initial-branch=main")
		if err := os.WriteFile(filepath.Join(srcSub, "s.txt"), []byte("sub\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(t, srcSub, "add", ".")
		runGit(t, srcSub, "commit", "-q", "-m", "sub-init")

		runGit(t, superDir, "init", "-q", "--initial-branch=main")
		runGit(t, superDir, "-c", "protocol.file.allow=always", "submodule", "add", "-q", srcSub, "sub")
		runGit(t, superDir, "commit", "-q", "-m", "add-sub")

		subMain := filepath.Join(superDir, "sub")
		runGit(t, subMain, "worktree", "add", "-q", "-b", "sub-feat", subWT)

		canonSubMain, err := filepath.EvalSymlinks(subMain)
		if err != nil {
			t.Fatal(err)
		}
		canonSubWT, err := filepath.EvalSymlinks(subWT)
		if err != nil {
			t.Fatal(err)
		}
		canonModulesDir, err := filepath.EvalSymlinks(filepath.Join(superDir, ".git", "modules"))
		if err != nil {
			t.Fatal(err)
		}
		canonCommonDir, err := filepath.EvalSymlinks(filepath.Join(superDir, ".git", "modules", "sub"))
		if err != nil {
			t.Fatal(err)
		}

		// Probe linked worktree under ProbeRepository: must include real submodule main root.
		evUnpinned, err := ProbeRepository(ctx, subWT, HostTrustTrusted, []string{"probe:sub-wt"}, 100, lim, nil, nil)
		if err != nil || evUnpinned.UnavailableReason != nil {
			t.Fatalf("ProbeRepository(subWT) failed: %+v, err=%v", evUnpinned, err)
		}
		var sawMain, sawLinked bool
		for _, entry := range evUnpinned.WorktreeEntries {
			if entry.Path == canonModulesDir {
				t.Fatalf("ProbeRepository emitted bogus .git/modules worktree entry: %+v", evUnpinned.WorktreeEntries)
			}
			if entry.Path == canonSubMain && entry.GitDir != nil && *entry.GitDir == canonCommonDir {
				sawMain = true
			}
			if entry.Path == canonSubWT && entry.GitDir != nil {
				sawLinked = true
			}
		}
		if !sawMain || !sawLinked {
			t.Fatalf("ProbeRepository(subWT) missing main=%v or linked=%v: %+v", sawMain, sawLinked, evUnpinned.WorktreeEntries)
		}

		// createRepository must record submodule main checkout as CurrentPath and avoid spurious moves.
		view := NewRepositoryCurrentView()
		resCreate, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evUnpinned})
		if err != nil || resCreate.Kind != ResolutionCreate || len(resCreate.Repositories) != 1 {
			t.Fatalf("ResolveRepository(subWT) failed: kind=%s repos=%d err=%v",
				resCreate.Kind, len(resCreate.Repositories), err)
		}
		if resCreate.Repositories[0].CurrentPath != canonSubMain {
			t.Fatalf("expected CurrentPath=%q, got %q", canonSubMain, resCreate.Repositories[0].CurrentPath)
		}
		applyResolutionToView(view, resCreate)

		evMain, err := ProbeRepository(ctx, subMain, HostTrustTrusted, []string{"probe:sub-main"}, 200, lim,
			view.KnownAdminPaths(), view.KnownHeadOids())
		if err != nil || evMain.UnavailableReason != nil {
			t.Fatalf("ProbeRepository(subMain) failed: %+v, err=%v", evMain, err)
		}
		resMain, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evMain})
		if err != nil {
			t.Fatalf("ResolveRepository(subMain) failed: %v", err)
		}
		for _, tr := range resMain.Transitions {
			if tr.Kind == TransitionRepositoryMoved {
				t.Fatalf("probing submodule main checkout falsely emitted TransitionRepositoryMoved")
			}
		}

		// Probe linked worktree under ProbeRepositoryPinned: real main included, zero bogus .git/modules.
		pinned := openPinned(t, canonSubWT)
		evPinned, err := ProbeRepositoryPinned(ctx, pinned, canonSubWT, HostTrustTrusted, []string{"probe:sub-pinned"}, 300, lim, nil, nil)
		if err != nil || evPinned.UnavailableReason != nil {
			t.Fatalf("ProbeRepositoryPinned(subWT) failed: %+v, err=%v", evPinned, err)
		}
		sawMain, sawLinked = false, false
		for _, entry := range evPinned.WorktreeEntries {
			if entry.Path == canonModulesDir {
				t.Fatalf("ProbeRepositoryPinned emitted bogus .git/modules worktree entry: %+v", evPinned.WorktreeEntries)
			}
			if entry.Path == canonSubMain {
				sawMain = true
			}
			if entry.Path == canonSubWT {
				sawLinked = true
			}
		}
		if !sawMain || !sawLinked {
			t.Fatalf("ProbeRepositoryPinned(subWT) missing main=%v or linked=%v: %+v", sawMain, sawLinked, evPinned.WorktreeEntries)
		}

		// When core.worktree is removed from non-.git commonDir, NEVER fabricate .git/modules!
		runGit(t, subMain, "config", "--unset", "core.worktree")
		evPinnedNoWT, err := ProbeRepositoryPinned(
			ctx, pinned, canonSubWT, HostTrustTrusted, []string{"probe:sub-pinned-nowt"}, 400, lim, nil, nil,
		)
		if err != nil || evPinnedNoWT.UnavailableReason != nil {
			t.Fatalf("ProbeRepositoryPinned(subWT without core.worktree) failed: %+v, err=%v", evPinnedNoWT, err)
		}
		for _, entry := range evPinnedNoWT.WorktreeEntries {
			if entry.Path == canonModulesDir {
				t.Fatalf("fabricated bogus .git/modules entry when core.worktree absent: %+v", evPinnedNoWT.WorktreeEntries)
			}
		}
	})

	for _, tc := range []struct {
		name     string
		relative bool
	}{
		{name: "separate_git_dir_abs_core_worktree", relative: false},
		{name: "separate_git_dir_rel_core_worktree", relative: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := makePrivateTempDir(t)
			extGitDir := filepath.Join(base, "ext-gitdir")
			workMain := filepath.Join(base, "work-main")
			sepWT := filepath.Join(base, "sep-wt")

			runGit(t, base, "init", "-q", "--initial-branch=main", "--separate-git-dir="+extGitDir, workMain)
			wtCfgVal := workMain
			if tc.relative {
				wtCfgVal = "../work-main"
			}
			runGit(t, workMain, "config", "core.worktree", wtCfgVal)
			if err := os.WriteFile(filepath.Join(workMain, "a.txt"), []byte("sep\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			runGit(t, workMain, "add", ".")
			runGit(t, workMain, "commit", "-q", "-m", "sep-init")
			runGit(t, workMain, "worktree", "add", "-q", "-b", "sep-feat", sepWT)

			canonBase, err := filepath.EvalSymlinks(base)
			if err != nil {
				t.Fatal(err)
			}
			canonWorkMain, err := filepath.EvalSymlinks(workMain)
			if err != nil {
				t.Fatal(err)
			}
			canonSepWT, err := filepath.EvalSymlinks(sepWT)
			if err != nil {
				t.Fatal(err)
			}
			canonExtGitDir, err := filepath.EvalSymlinks(extGitDir)
			if err != nil {
				t.Fatal(err)
			}

			evUnpinned, err := ProbeRepository(ctx, sepWT, HostTrustTrusted, []string{"probe:sep-wt"}, 100, lim, nil, nil)
			if err != nil || evUnpinned.UnavailableReason != nil {
				t.Fatalf("ProbeRepository(sepWT) failed: %+v, err=%v", evUnpinned, err)
			}
			var sawMain, sawLinked bool
			for _, entry := range evUnpinned.WorktreeEntries {
				if entry.Path == canonBase {
					t.Fatalf("ProbeRepository emitted bogus parent dir of external gitdir: %+v", evUnpinned.WorktreeEntries)
				}
				if entry.Path == canonWorkMain && entry.GitDir != nil && *entry.GitDir == canonExtGitDir {
					sawMain = true
				}
				if entry.Path == canonSepWT && entry.GitDir != nil {
					sawLinked = true
				}
			}
			if !sawMain || !sawLinked {
				t.Fatalf("ProbeRepository(sepWT) missing main=%v or linked=%v: %+v", sawMain, sawLinked, evUnpinned.WorktreeEntries)
			}

			// createRepository must record work-main as CurrentPath (not sep-wt).
			view := NewRepositoryCurrentView()
			resCreate, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evUnpinned})
			if err != nil || resCreate.Kind != ResolutionCreate || len(resCreate.Repositories) != 1 {
				t.Fatalf("ResolveRepository(sepWT) failed: kind=%s repos=%d err=%v",
					resCreate.Kind, len(resCreate.Repositories), err)
			}
			if resCreate.Repositories[0].CurrentPath != canonWorkMain {
				t.Fatalf("expected CurrentPath=%q, got %q", canonWorkMain, resCreate.Repositories[0].CurrentPath)
			}
			applyResolutionToView(view, resCreate)

			evMain, err := ProbeRepository(ctx, workMain, HostTrustTrusted, []string{"probe:sep-main"}, 200, lim,
				view.KnownAdminPaths(), view.KnownHeadOids())
			if err != nil || evMain.UnavailableReason != nil {
				t.Fatalf("ProbeRepository(workMain) failed: %+v, err=%v", evMain, err)
			}
			resMain, err := ResolveRepository(RepositoryResolveInput{View: view, Evidence: &evMain})
			if err != nil {
				t.Fatalf("ResolveRepository(workMain) failed: %v", err)
			}
			for _, tr := range resMain.Transitions {
				if tr.Kind == TransitionRepositoryMoved {
					t.Fatalf("probing work-main after sep-wt falsely emitted TransitionRepositoryMoved")
				}
			}

			// ProbeRepositoryPinned must also emit real work-main and zero bogus parent entry.
			pinned := openPinned(t, canonSepWT)
			evPinned, err := ProbeRepositoryPinned(ctx, pinned, canonSepWT, HostTrustTrusted, []string{"probe:sep-pinned"}, 300, lim, nil, nil)
			if err != nil || evPinned.UnavailableReason != nil {
				t.Fatalf("ProbeRepositoryPinned(sepWT) failed: %+v, err=%v", evPinned, err)
			}
			sawMain, sawLinked = false, false
			for _, entry := range evPinned.WorktreeEntries {
				if entry.Path == canonBase {
					t.Fatalf("ProbeRepositoryPinned emitted bogus parent dir of external gitdir: %+v", evPinned.WorktreeEntries)
				}
				if entry.Path == canonWorkMain {
					sawMain = true
				}
				if entry.Path == canonSepWT {
					sawLinked = true
				}
			}
			if !sawMain || !sawLinked {
				t.Fatalf("ProbeRepositoryPinned(sepWT) missing main=%v or linked=%v: %+v", sawMain, sawLinked, evPinned.WorktreeEntries)
			}
		})
	}
}
