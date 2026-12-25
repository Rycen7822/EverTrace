package repo

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"evertrace/internal/canonical"
	"evertrace/internal/security"
)

const (
	maxAncestorDepth  = 64
	maxLooseRefDepth  = 16
	maxAdminFileBytes = 4096
)

// WorkspaceGitLocation identifies a discovered Git repository/worktree root on disk.
type WorkspaceGitLocation struct {
	WorktreePath        string
	GitDir              string
	CommonDir           string
	CommonDirFilesystem FilesystemIdentity
}

// LocateWorkspaceGit walks up to 64 ancestors from candidate using pure-FS
// O_NOFOLLOW checks (via security.ConfinedRoot), identifying standard `.git/`
// directories, `.git` pointer files (linked worktrees/submodules), and bare
// repositories (requiring HEAD + objects + refs and valid HEAD syntax).
// Returns (nil, nil) when no Git repository exists on the ancestor chain.
func LocateWorkspaceGit(ctx context.Context, candidate string) (*WorkspaceGitLocation, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !filepath.IsAbs(candidate) {
		return nil, &ProbeUnavailableError{Reason: ReasonPathMissing}
	}
	cur := filepath.Clean(candidate)
	for depth := 0; ; depth++ {
		if depth >= maxAncestorDepth || ctx.Err() != nil {
			return nil, &ProbeUnavailableError{Reason: ReasonTimeout}
		}

		var st unix.Stat_t
		err := lstatNoEINTR(cur, &st)
		if err != nil {
			if errors.Is(err, unix.ENOENT) {
				parent := filepath.Dir(cur)
				if parent == cur {
					break
				}
				cur = parent
				continue
			}
			return nil, &ProbeUnavailableError{Reason: mapErrno(err)}
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
		}

		var markerSt unix.Stat_t
		markerErr := lstatNoEINTR(filepath.Join(cur, ".git"), &markerSt)
		hasMarker := false
		if markerErr == nil {
			hasMarker = true
		} else if !errors.Is(markerErr, unix.ENOENT) {
			return nil, &ProbeUnavailableError{Reason: mapErrno(markerErr)}
		}

		if !hasMarker {
			present := 0
			for _, name := range []string{"HEAD", "objects", "refs"} {
				var tmp unix.Stat_t
				e := lstatNoEINTR(filepath.Join(cur, name), &tmp)
				if e == nil {
					present++
				} else if !errors.Is(e, unix.ENOENT) {
					return nil, &ProbeUnavailableError{Reason: mapErrno(e)}
				}
			}
			if present != 3 {
				parent := filepath.Dir(cur)
				if parent == cur {
					break
				}
				cur = parent
				continue
			}
		}

		root, err := security.OpenExternalSource(cur)
		if err != nil {
			return nil, mapAdminConfinedError(err)
		}

		var gitDir string
		if hasMarker {
			switch markerSt.Mode & unix.S_IFMT {
			case unix.S_IFDIR:
				gitDir = filepath.Join(cur, ".git")
			case unix.S_IFREG:
				pointer, ok, perr := readAdminText(ctx, root, ".git")
				if perr != nil {
					_ = root.Close()
					return nil, perr
				}
				if !ok {
					_ = root.Close()
					return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
				}
				target, hasPrefix := strings.CutPrefix(pointer, "gitdir: ")
				if !hasPrefix {
					_ = root.Close()
					return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
				}
				resolved, perr := resolveAdminPointer(ctx, cur, target)
				if perr != nil {
					_ = root.Close()
					return nil, perr
				}
				gitDir = resolved
			default:
				_ = root.Close()
				return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
			}
		} else {
			gitDir = cur
		}

		admin, err := security.OpenExternalSource(gitDir)
		if err != nil {
			_ = root.Close()
			return nil, mapAdminConfinedError(err)
		}
		headText, hasHead, perr := readAdminText(ctx, admin, "HEAD")
		if perr != nil {
			_ = admin.Close()
			_ = root.Close()
			return nil, perr
		}
		if !hasHead {
			_ = admin.Close()
			_ = root.Close()
			return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
		}
		if !strings.HasPrefix(headText, "ref: refs/") {
			if _, oidErr := ParseGitOid(headText); oidErr != nil {
				_ = admin.Close()
				_ = root.Close()
				return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
			}
		}

		commonDir := gitDir
		commonText, hasCommon, perr := readAdminText(ctx, admin, "commondir")
		if perr != nil {
			_ = admin.Close()
			_ = root.Close()
			return nil, perr
		}
		if hasCommon {
			resolved, perr := resolveAdminPointer(ctx, gitDir, commonText)
			if perr != nil {
				_ = admin.Close()
				_ = root.Close()
				return nil, perr
			}
			commonDir = resolved
		}

		common, err := security.OpenExternalSource(commonDir)
		if err != nil {
			_ = admin.Close()
			_ = root.Close()
			return nil, mapAdminConfinedError(err)
		}
		for _, sub := range []string{"objects", "refs"} {
			subRoot, err := security.OpenExternalSource(filepath.Join(commonDir, sub))
			if err != nil {
				_ = common.Close()
				_ = admin.Close()
				_ = root.Close()
				return nil, mapAdminConfinedError(err)
			}
			revalErr := subRoot.Revalidate()
			_ = subRoot.Close()
			if revalErr != nil {
				_ = common.Close()
				_ = admin.Close()
				_ = root.Close()
				return nil, mapAdminConfinedError(revalErr)
			}
		}
		commonID := common.Identity()
		revalRoot := root.Revalidate()
		revalAdmin := admin.Revalidate()
		revalCommon := common.Revalidate()
		_ = common.Close()
		_ = admin.Close()
		_ = root.Close()

		if revalRoot != nil {
			return nil, mapAdminConfinedError(revalRoot)
		}
		if revalAdmin != nil {
			return nil, mapAdminConfinedError(revalAdmin)
		}
		if revalCommon != nil {
			return nil, mapAdminConfinedError(revalCommon)
		}
		if ctx.Err() != nil {
			return nil, &ProbeUnavailableError{Reason: ReasonTimeout}
		}
		return &WorkspaceGitLocation{
			WorktreePath: cur,
			GitDir:       gitDir,
			CommonDir:    commonDir,
			CommonDirFilesystem: FilesystemIdentity{
				Device: commonID.Dev,
				Inode:  commonID.Ino,
			},
		}, nil
	}
	return nil, nil
}

// WorkspaceHasGitSigns reports whether candidate lies inside a Git repository or bare repo.
func WorkspaceHasGitSigns(ctx context.Context, candidate string) (bool, error) {
	loc, err := LocateWorkspaceGit(ctx, candidate)
	if err != nil {
		return false, err
	}
	return loc != nil, nil
}

func mapAdminConfinedError(err error) *ProbeUnavailableError {
	if errors.Is(err, security.ErrDeadline) {
		return &ProbeUnavailableError{Reason: ReasonTimeout}
	}
	return &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
}

func readAdminText(ctx context.Context, root *security.ConfinedRoot, name string) (string, bool, *ProbeUnavailableError) {
	id, err := root.ProbeRegularFile(ctx, name)
	if err != nil {
		return "", false, mapAdminConfinedError(err)
	}
	if id == nil {
		return "", false, nil
	}
	if id.Size > maxAdminFileBytes {
		return "", false, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	data, _, err := root.ReadFileBounded(ctx, name, maxAdminFileBytes, security.LimitSingleFile)
	if err != nil {
		return "", false, mapAdminConfinedError(err)
	}
	if !utf8.Valid(data) {
		return "", false, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	text := strings.TrimRight(string(data), "\r\n")
	if text == "" {
		return "", false, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	for _, r := range text {
		if unicode.IsControl(r) {
			return "", false, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
		}
	}
	return text, true, nil
}

func resolveAdminPointer(ctx context.Context, base, value string) (string, *ProbeUnavailableError) {
	var cur string
	var parts []string
	if strings.HasPrefix(value, "/") {
		cur = "/"
		parts = strings.Split(value[1:], "/")
	} else {
		cur = filepath.Clean(base)
		parts = strings.Split(value, "/")
	}
	for depth, part := range parts {
		if depth >= maxAncestorDepth || ctx.Err() != nil {
			return "", &ProbeUnavailableError{Reason: ReasonTimeout}
		}
		switch part {
		case "", ".":
			continue
		case "..":
			parent := filepath.Dir(cur)
			if parent == cur {
				return "", &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
			}
			cur = parent
		default:
			cur = filepath.Join(cur, part)
		}
		var st unix.Stat_t
		if err := lstatNoEINTR(cur, &st); err != nil {
			return "", &ProbeUnavailableError{Reason: mapErrno(err)}
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return "", &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
		}
	}
	return cur, nil
}

type parsedHead struct {
	oid      *GitOid
	branch   *string
	detached bool
}

func readHeadFromDisk(gitDir string, refMap map[string]GitOid) (parsedHead, *ProbeUnavailableError) {
	raw, err := readRegularNoFollowBounded(filepath.Join(gitDir, "HEAD"), maxAdminFileBytes)
	if err != nil {
		return parsedHead{}, err
	}
	if !utf8.Valid(raw) {
		return parsedHead{}, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	line := strings.TrimRight(string(raw), "\r\n")
	if target, ok := strings.CutPrefix(line, "ref: "); ok {
		if !strings.HasPrefix(target, "refs/") {
			return parsedHead{}, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
		}
		for _, r := range target {
			if unicode.IsControl(r) {
				return parsedHead{}, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
			}
		}
		var oidPtr *GitOid
		if oid, found := refMap[target]; found {
			o := oid
			oidPtr = &o
		}
		b := target
		return parsedHead{oid: oidPtr, branch: &b, detached: false}, nil
	}
	oid, parseErr := ParseGitOid(line)
	if parseErr != nil {
		return parsedHead{}, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	return parsedHead{oid: &oid, detached: true}, nil
}

func readRefsFromDisk(commonDir string, limits ProbeLimits, evidence *GitProbeEvidence) map[string]GitOid {
	refMap := make(map[string]GitOid)
	overflow := false

	// 1. packed-refs (lower precedence than loose refs).
	packedPath := filepath.Join(commonDir, "packed-refs")
	if data, err := readRegularNoFollowBounded(packedPath, int64(limits.MaxStdoutBytes)); err == nil && utf8.Valid(data) {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSuffix(line, "\r")
			if line == "" || line[0] == '#' || line[0] == '^' {
				continue
			}
			oidStr, name, ok := strings.Cut(line, " ")
			if !ok || name == "" {
				continue
			}
			oid, err := ParseGitOid(oidStr)
			if err != nil {
				continue
			}
			refMap[name] = oid
			if len(refMap) > limits.MaxRecords {
				overflow = true
				break
			}
		}
	}

	// 2. Loose refs/ walk (max depth 16, no symlinks; loose overrides packed).
	type dirItem struct {
		dir    string
		prefix string
		depth  int
	}
	type symref struct {
		name   string
		target string
	}
	stack := []dirItem{{dir: filepath.Join(commonDir, "refs"), prefix: "refs", depth: 0}}
	var symrefs []symref
	for len(stack) > 0 && !overflow {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if top.depth > maxLooseRefDepth {
			continue
		}
		entries, err := os.ReadDir(top.dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			name := entry.Name()
			if !utf8.ValidString(name) {
				continue
			}
			entryPath := filepath.Join(top.dir, name)
			var st unix.Stat_t
			if err := lstatNoEINTR(entryPath, &st); err != nil {
				continue
			}
			fullRef := top.prefix + "/" + name
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFDIR:
				stack = append(stack, dirItem{dir: entryPath, prefix: fullRef, depth: top.depth + 1})
			case unix.S_IFREG:
				raw, rerr := readRegularNoFollowBounded(entryPath, 512)
				if rerr != nil || !utf8.Valid(raw) {
					continue
				}
				val := strings.TrimRight(string(raw), "\r\n")
				if target, ok := strings.CutPrefix(val, "ref: "); ok {
					symrefs = append(symrefs, symref{name: fullRef, target: target})
				} else if oid, err := ParseGitOid(val); err == nil {
					refMap[fullRef] = oid
					if len(refMap) > limits.MaxRecords {
						overflow = true
						break
					}
				}
			}
		}
	}
	for _, sym := range symrefs {
		if oid, ok := refMap[sym.target]; ok {
			refMap[sym.name] = oid
		}
	}

	if overflow || len(refMap) > limits.MaxRecords {
		evidence.Omissions = append(evidence.Omissions, ProbeOmission{
			Field:  ProbeFieldRefTips,
			Reason: ReasonOutputLimitExceeded,
		})
		evidence.RefTips = nil
	} else {
		tips := make([]RefTip, 0, len(refMap))
		for name, oid := range refMap {
			tips = append(tips, RefTip{Name: name, Oid: oid})
		}
		slices.SortFunc(tips, func(a, b RefTip) int { return strings.Compare(a.Name, b.Name) })
		evidence.RefTips = tips
	}
	return refMap
}

func readRemotesFromDisk(commonDir string, limits ProbeLimits, evidence *GitProbeEvidence) {
	configPath := filepath.Join(commonDir, "config")
	var st unix.Stat_t
	if err := lstatNoEINTR(configPath, &st); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return
		}
		evidence.Omissions = append(evidence.Omissions, ProbeOmission{
			Field:  ProbeFieldRemoteFingerprints,
			Reason: ReasonCorruptAdminMetadata,
		})
		return
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size > int64(limits.MaxStdoutBytes) {
		evidence.Omissions = append(evidence.Omissions, ProbeOmission{
			Field:  ProbeFieldRemoteFingerprints,
			Reason: ReasonCorruptAdminMetadata,
		})
		return
	}
	raw, perr := readRegularNoFollowBounded(configPath, int64(limits.MaxStdoutBytes))
	if perr != nil || !utf8.Valid(raw) {
		evidence.Omissions = append(evidence.Omissions, ProbeOmission{
			Field:  ProbeFieldRemoteFingerprints,
			Reason: ReasonCorruptAdminMetadata,
		})
		return
	}

	inRemote := false
	fpSet := make(map[string]struct{})
	dropped := false
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			header := strings.TrimSpace(line[1 : len(line)-1])
			inRemote = len(header) >= 7 &&
				strings.EqualFold(header[:7], "remote ") &&
				strings.ContainsRune(header, '"')
			continue
		}
		if !inRemote {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(key), "url") {
			continue
		}
		trimmed := strings.TrimSpace(val)
		if len(trimmed) >= 2 && trimmed[0] == '"' && trimmed[len(trimmed)-1] == '"' {
			trimmed = trimmed[1 : len(trimmed)-1]
		}
		fp, err := RemoteFingerprint(trimmed)
		if err != nil {
			dropped = true
		} else {
			fpSet[fp] = struct{}{}
		}
	}

	fps := make([]string, 0, len(fpSet))
	for fp := range fpSet {
		fps = append(fps, fp)
	}
	slices.Sort(fps)
	evidence.RemoteFingerprints = fps
	if dropped {
		evidence.Omissions = append(evidence.Omissions, ProbeOmission{
			Field:  ProbeFieldRemoteFingerprints,
			Reason: ReasonCorruptAdminMetadata,
		})
	}
}

type coreConfigOnDisk struct {
	bare     bool
	worktree string
}

func isBareRepositoryOnDisk(commonDir string, limits ProbeLimits) bool {
	return readCoreConfigOnDisk(commonDir, limits).bare
}

func readCoreConfigOnDisk(commonDir string, limits ProbeLimits) coreConfigOnDisk {
	configPath := filepath.Join(commonDir, "config")
	raw, perr := readRegularNoFollowBounded(configPath, int64(limits.MaxStdoutBytes))
	if perr != nil || !utf8.Valid(raw) {
		return coreConfigOnDisk{}
	}
	var cfg coreConfigOnDisk
	inCore := false
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(rawLine, "\r"))
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			header, rest, ok := parseConfigSectionHeader(line)
			if !ok {
				inCore = false
				continue
			}
			inCore = strings.EqualFold(header, "core")
			if rest == "" || !inCore {
				continue
			}
			line = rest
		}
		if !inCore {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			bareKey := line
			if idx := strings.IndexAny(bareKey, "#;"); idx >= 0 {
				bareKey = bareKey[:idx]
			}
			if strings.EqualFold(strings.TrimSpace(bareKey), "bare") {
				cfg.bare = true
			}
			continue
		}
		key = strings.TrimSpace(key)
		switch {
		case strings.EqualFold(key, "bare"):
			v, valid := parseGitConfigValue(val)
			if !valid {
				continue
			}
			v = strings.TrimSpace(v)
			cfg.bare = strings.EqualFold(v, "true") || strings.EqualFold(v, "yes") || strings.EqualFold(v, "on") || v == "1"
		case strings.EqualFold(key, "worktree"):
			v, valid := parseGitConfigValue(val)
			if !valid {
				continue
			}
			if strings.ContainsAny(v, "\x00\n\r") {
				cfg.worktree = ""
				continue
			}
			cfg.worktree = v
		}
	}
	return cfg
}

func parseConfigSectionHeader(line string) (header string, rest string, ok bool) {
	if !strings.HasPrefix(line, "[") {
		return "", "", false
	}
	inQuote := false
	end := -1
	for i := 1; i < len(line); i++ {
		ch := line[i]
		if inQuote {
			if ch == '\\' {
				i++
				continue
			}
			if ch == '"' {
				inQuote = false
			}
			continue
		}
		if ch == '"' {
			inQuote = true
			continue
		}
		if ch == ']' {
			end = i
			break
		}
	}
	if end < 0 || inQuote {
		return "", "", false
	}
	header = strings.TrimSpace(line[1:end])
	rest = strings.TrimSpace(line[end+1:])
	if rest != "" && (rest[0] == '#' || rest[0] == ';') {
		rest = ""
	}
	return header, rest, true
}

func parseGitConfigValue(raw string) (string, bool) {
	var out strings.Builder
	var pendingWS []byte
	inQuote := false
	started := false
	for i := 0; i < len(raw); i++ {
		ch := raw[i]
		if !inQuote {
			if ch == '#' || ch == ';' {
				break
			}
			if ch == ' ' || ch == '\t' {
				if started {
					pendingWS = append(pendingWS, ch)
				}
				continue
			}
			if ch == '\r' {
				continue
			}
			if len(pendingWS) > 0 {
				out.Write(pendingWS)
				pendingWS = pendingWS[:0]
			}
			if ch == '"' {
				inQuote = true
				started = true
				continue
			}
			started = true
			if ch == '\\' {
				if i+1 >= len(raw) {
					return "", false
				}
				i++
				esc, ok := unescapeGitConfigByte(raw[i])
				if !ok {
					return "", false
				}
				out.WriteByte(esc)
				continue
			}
			out.WriteByte(ch)
		} else {
			if ch == '"' {
				inQuote = false
				continue
			}
			if ch == '\\' {
				if i+1 >= len(raw) {
					return "", false
				}
				i++
				esc, ok := unescapeGitConfigByte(raw[i])
				if !ok {
					return "", false
				}
				out.WriteByte(esc)
				continue
			}
			out.WriteByte(ch)
		}
	}
	if inQuote {
		return "", false
	}
	return out.String(), true
}

func unescapeGitConfigByte(b byte) (byte, bool) {
	switch b {
	case '\\':
		return '\\', true
	case '"':
		return '"', true
	case 'n':
		return '\n', true
	case 't':
		return '\t', true
	case 'b':
		return '\b', true
	default:
		return 0, false
	}
}

func resolveMainRootFromCoreConfig(commonDir string, coreCfg coreConfigOnDisk) (string, bool) {
	if coreCfg.worktree != "" {
		mainRoot := coreCfg.worktree
		if !filepath.IsAbs(mainRoot) {
			mainRoot = filepath.Join(commonDir, mainRoot)
		}
		return filepath.Clean(mainRoot), true
	}
	if filepath.Base(commonDir) == ".git" {
		return filepath.Dir(commonDir), false
	}
	return "", false
}

func verifyMainWorktreeOnDisk(mainPath, commonDir string, fromCoreWorktree bool) bool {
	if gd, ok := readWorktreeGitDirOnDisk(mainPath); ok {
		return gd == commonDir
	}
	if !fromCoreWorktree {
		return false
	}
	// Explicitly configured core.worktree (e.g. `git --git-dir=... --work-tree=... init`)
	// may omit `<worktree>/.git`; accept only an existing directory with no `.git` entry.
	fi, err := os.Stat(mainPath)
	if err != nil || !fi.IsDir() {
		return false
	}
	var dotGitSt unix.Stat_t
	return errors.Is(lstatNoEINTR(filepath.Join(mainPath, ".git"), &dotGitSt), unix.ENOENT)
}

func readWorktreesFromDisk(
	commonDir string,
	activeGitDir string,
	includeEntryGitDirs bool,
	refMap map[string]GitOid,
	limits ProbeLimits,
	evidence *GitProbeEvidence,
) {
	var entries []WorktreeAdminEntry
	if commonDir == activeGitDir {
		var mainPath string
		if evidence.WorktreeRoot != nil && *evidence.WorktreeRoot != "" {
			mainPath = *evidence.WorktreeRoot
		} else if coreCfg := readCoreConfigOnDisk(commonDir, limits); !coreCfg.bare {
			if root, _ := resolveMainRootFromCoreConfig(commonDir, coreCfg); root != "" {
				mainPath = root
				if canon, err := filepath.EvalSymlinks(root); err == nil {
					mainPath = canon
				}
			}
		}
		if mainPath != "" && mainPath != commonDir {
			mainHead, mainHeadErr := readHeadFromDisk(commonDir, refMap)
			c := commonDir
			entry := WorktreeAdminEntry{
				Path:   mainPath,
				GitDir: &c,
			}
			if mainHeadErr == nil {
				entry.Head = mainHead.oid
				entry.Branch = mainHead.branch
				entry.Detached = mainHead.detached
			}
			entries = append(entries, entry)
		}
	} else if coreCfg := readCoreConfigOnDisk(commonDir, limits); !coreCfg.bare {
		if mainRoot, fromCoreWorktree := resolveMainRootFromCoreConfig(commonDir, coreCfg); mainRoot != "" && mainRoot != commonDir {
			mainPath := mainRoot
			if canon, err := filepath.EvalSymlinks(mainRoot); err == nil {
				mainPath = canon
			}
			if mainPath != "" && mainPath != commonDir && verifyMainWorktreeOnDisk(mainPath, commonDir, fromCoreWorktree) {
				var mainGitDir *string
				if includeEntryGitDirs {
					c := commonDir
					mainGitDir = &c
				}
				mainHead, mainHeadErr := readHeadFromDisk(commonDir, refMap)
				entry := WorktreeAdminEntry{
					Path:   mainPath,
					GitDir: mainGitDir,
				}
				if mainHeadErr == nil {
					entry.Head = mainHead.oid
					entry.Branch = mainHead.branch
					entry.Detached = mainHead.detached
				}
				entries = append(entries, entry)
			}
		}
	}

	worktreesDir := filepath.Join(commonDir, "worktrees")
	if dirEntries, err := os.ReadDir(worktreesDir); err == nil {
		for _, de := range dirEntries {
			entryPath := filepath.Join(worktreesDir, de.Name())
			var st unix.Stat_t
			if err := lstatNoEINTR(entryPath, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
				continue
			}
			adminDir := entryPath
			if canon, err := filepath.EvalSymlinks(entryPath); err == nil {
				adminDir = canon
			}
			gitdirRaw, perr := readRegularNoFollowBounded(filepath.Join(adminDir, "gitdir"), maxAdminFileBytes)
			if perr != nil || !utf8.Valid(gitdirRaw) {
				continue
			}
			dotGit := strings.TrimRight(string(gitdirRaw), "\r\n")
			if dotGit == "" {
				continue
			}
			if !filepath.IsAbs(dotGit) {
				dotGit = filepath.Join(adminDir, dotGit)
			}
			wtRoot := filepath.Dir(dotGit)
			if wtRoot == "" {
				continue
			}
			isActive := adminDir == activeGitDir
			var (
				pathStr  string
				prunable bool
			)
			if isActive {
				if evidence.WorktreeRoot != nil {
					pathStr = *evidence.WorktreeRoot
				} else {
					pathStr = wtRoot
				}
			} else if _, statErr := os.Stat(wtRoot); statErr == nil {
				if canon, err := filepath.EvalSymlinks(wtRoot); err == nil {
					pathStr = canon
				} else {
					pathStr = wtRoot
				}
			} else {
				pathStr = wtRoot
				prunable = true
			}
			_, lockedErr := os.Stat(filepath.Join(adminDir, "locked"))
			locked := lockedErr == nil
			wtHead, wtHeadErr := readHeadFromDisk(adminDir, refMap)

			var gdPtr *string
			if isActive {
				ad := adminDir
				gdPtr = &ad
			} else if includeEntryGitDirs && !prunable {
				if gd, ok := readWorktreeGitDirOnDisk(pathStr); ok {
					gdPtr = &gd
				}
			}
			entry := WorktreeAdminEntry{
				Path:     pathStr,
				GitDir:   gdPtr,
				Locked:   locked,
				Prunable: prunable,
			}
			if wtHeadErr == nil {
				entry.Head = wtHead.oid
				entry.Branch = wtHead.branch
				entry.Detached = wtHead.detached
			}
			entries = append(entries, entry)
		}
	}

	if len(entries) > limits.MaxRecords {
		evidence.WorktreeListComplete = false
		evidence.Omissions = append(evidence.Omissions, ProbeOmission{
			Field:  ProbeFieldWorktreeList,
			Reason: ReasonOutputLimitExceeded,
		})
		evidence.WorktreeEntries = nil
	} else {
		evidence.WorktreeListComplete = true
		evidence.WorktreeEntries = entries
	}
}

func readWorktreeGitDirOnDisk(worktreeRoot string) (string, bool) {
	dotGit := filepath.Join(worktreeRoot, ".git")
	var st unix.Stat_t
	if err := lstatNoEINTR(dotGit, &st); err != nil {
		return "", false
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		if canon, err := filepath.EvalSymlinks(dotGit); err == nil {
			return canon, true
		}
		return dotGit, true
	case unix.S_IFREG:
		raw, perr := readRegularNoFollowBounded(dotGit, maxAdminFileBytes)
		if perr != nil || !utf8.Valid(raw) {
			return "", false
		}
		firstLine, _, _ := strings.Cut(string(raw), "\n")
		firstLine = strings.TrimSuffix(firstLine, "\r")
		target, ok := strings.CutPrefix(firstLine, "gitdir:")
		if !ok {
			return "", false
		}
		target = strings.TrimSpace(target)
		if target == "" {
			return "", false
		}
		joined := target
		if !filepath.IsAbs(joined) {
			joined = filepath.Join(worktreeRoot, target)
		}
		if canon, err := filepath.EvalSymlinks(joined); err == nil {
			return canon, true
		}
		return filepath.Clean(joined), true
	default:
		return "", false
	}
}

func probeStatusAndVerifyHead(
	ctx context.Context,
	cwd string,
	limits ProbeLimits,
	evidence *GitProbeEvidence,
) error {
	pushAll := func(reason ProbeUnavailableReason) {
		for _, field := range []ProbeField{ProbeFieldTrackedDiff, ProbeFieldIndex, ProbeFieldUntrackedManifest} {
			evidence.Omissions = append(evidence.Omissions, ProbeOmission{Field: field, Reason: reason})
		}
	}

	out, perr := runOp(ctx, cwd, GitProbeOp{Kind: OpStatusPorcelainV2Branch}, limits)
	if perr != nil {
		pushAll(perr.Reason)
		return nil
	}
	if !out.hasCode || out.code != 0 || out.truncated || out.timedOut {
		reason := ReasonCorruptAdminMetadata
		if out.timedOut {
			reason = ReasonTimeout
		} else if out.truncated {
			reason = ReasonOutputLimitExceeded
		}
		pushAll(reason)
		return nil
	}

	var (
		hasStatusOid      bool
		statusOid         *GitOid
		hasStatusDetached bool
		statusDetached    bool
		nonHeader         [][]byte
	)
	for _, rec := range bytes.Split(out.stdout, []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		if rest, ok := bytes.CutPrefix(rec, []byte("# ")); ok {
			if utf8.Valid(rest) {
				header := string(rest)
				if oidVal, ok := strings.CutPrefix(header, "branch.oid "); ok {
					hasStatusOid = true
					if oidVal == "(initial)" {
						statusOid = nil
					} else if parsed, err := ParseGitOid(oidVal); err == nil {
						p := parsed
						statusOid = &p
					} else {
						statusOid = nil
					}
				} else if headVal, ok := strings.CutPrefix(header, "branch.head "); ok {
					hasStatusDetached = true
					statusDetached = headVal == "(detached)"
				}
			}
		} else {
			nonHeader = append(nonHeader, rec)
		}
	}

	if hasStatusOid && !equalOptOid(statusOid, evidence.HeadOid) {
		return ErrHeadChanged
	}
	if hasStatusDetached && (evidence.DetachedHead == nil || *evidence.DetachedHead != statusDetached) {
		return ErrHeadChanged
	}

	if len(nonHeader) > limits.MaxRecords {
		pushAll(ReasonOutputLimitExceeded)
		return nil
	}

	var trackedBytes []byte
	var indexBytes []byte
	if evidence.HeadOid != nil {
		indexBytes = append(indexBytes, evidence.HeadOid.String()...)
		indexBytes = append(indexBytes, 0)
	}

	invalidUntracked := false
	untrackedSet := make(map[string]struct{})
	for _, rec := range nonHeader {
		trackedBytes = append(trackedBytes, rec...)
		trackedBytes = append(trackedBytes, 0)
		if bytes.HasPrefix(rec, []byte("? ")) {
			rawPath := rec[2:]
			if utf8.Valid(rawPath) {
				untrackedSet[string(rawPath)] = struct{}{}
			} else {
				invalidUntracked = true
			}
		} else if ((bytes.HasPrefix(rec, []byte("1 ")) || bytes.HasPrefix(rec, []byte("2 "))) &&
			len(rec) > 2 && rec[2] != '.') ||
			bytes.HasPrefix(rec, []byte("u ")) {
			indexBytes = append(indexBytes, rec...)
			indexBytes = append(indexBytes, 0)
		}
	}

	if d, err := canonical.SHA256(trackedDiffDigestTag, 1, canonical.Bytes(trackedBytes)); err == nil {
		h := hex.EncodeToString(d[:])
		evidence.TrackedDiffDigest = &h
	}
	if d, err := canonical.SHA256(indexDigestTag, 1, canonical.Bytes(indexBytes)); err == nil {
		h := hex.EncodeToString(d[:])
		evidence.IndexDigest = &h
	}
	if invalidUntracked {
		evidence.Omissions = append(evidence.Omissions, ProbeOmission{
			Field:  ProbeFieldUntrackedManifest,
			Reason: ReasonCorruptAdminMetadata,
		})
	}
	if len(untrackedSet) > limits.MaxUntrackedPaths {
		evidence.Omissions = append(evidence.Omissions, ProbeOmission{
			Field:  ProbeFieldUntrackedManifest,
			Reason: ReasonOutputLimitExceeded,
		})
	} else {
		untracked := make([]string, 0, len(untrackedSet))
		for p := range untrackedSet {
			untracked = append(untracked, p)
		}
		slices.Sort(untracked)
		seq := make([]canonical.Value, len(untracked))
		for i, p := range untracked {
			seq[i] = canonical.String(p)
		}
		if d, err := canonical.SHA256(untrackedDigestTag, 1, canonical.Seq(seq...)); err == nil {
			h := hex.EncodeToString(d[:])
			evidence.UntrackedManifestDigest = &h
		}
	}
	return nil
}

func probeGitOperation(ctx context.Context, cwd string, limits ProbeLimits, evidence *GitProbeEvidence) {
	if evidence.GitDir == nil {
		return
	}
	gitDir := *evidence.GitDir
	mergeBackend, hasMergeBackend := rebaseDirectoryState(
		filepath.Join(gitDir, "rebase-merge"),
		[]string{"head-name", "orig-head", "onto"},
		"",
	)
	applyBackend, hasApplyBackend := rebaseDirectoryState(
		filepath.Join(gitDir, "rebase-apply"),
		[]string{"rebasing"},
		"applying",
	)
	if hasMergeBackend && hasApplyBackend {
		evidence.GitOperation = GitOpOther
		return
	}
	if hasMergeBackend {
		evidence.GitOperation = mergeBackend
		return
	}
	if hasApplyBackend {
		evidence.GitOperation = applyBackend
		return
	}
	for _, spec := range []struct {
		name string
		op   GitOperation
	}{
		{"MERGE_HEAD", GitOpMerge},
		{"CHERRY_PICK_HEAD", GitOpCherryPick},
		{"REVERT_HEAD", GitOpRevert},
	} {
		if op, ok := commitMarkerState(ctx, cwd, filepath.Join(gitDir, spec.name), spec.op, evidence.ObjectFormat, limits); ok {
			evidence.GitOperation = op
			return
		}
	}
	if _, err := os.Stat(filepath.Join(gitDir, "BISECT_LOG")); err == nil {
		evidence.GitOperation = GitOpBisect
		return
	}
	evidence.GitOperation = GitOpNone
}

func rebaseDirectoryState(path string, required []string, forbidden string) (GitOperation, bool) {
	fd, err := openNoEINTR(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return "", false
		}
		return GitOpOther, true
	}
	defer unix.Close(fd)

	var opened unix.Stat_t
	if err := fstatNoEINTR(fd, &opened); err != nil {
		return GitOpOther, true
	}
	for _, name := range required {
		var st unix.Stat_t
		if err := fstatatNoEINTR(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
			return GitOpOther, true
		}
	}
	if forbidden != "" {
		var st unix.Stat_t
		if err := fstatatNoEINTR(fd, forbidden, &st, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(err, unix.ENOENT) {
			return GitOpOther, true
		}
	}
	var current unix.Stat_t
	if err := lstatNoEINTR(path, &current); err != nil {
		return GitOpOther, true
	}
	if opened.Dev != current.Dev || opened.Ino != current.Ino ||
		opened.Mtim != current.Mtim || opened.Ctim != current.Ctim {
		return GitOpOther, true
	}
	return GitOpRebase, true
}

func commitMarkerState(
	ctx context.Context,
	cwd string,
	path string,
	operation GitOperation,
	objectFormat GitObjectFormat,
	limits ProbeLimits,
) (GitOperation, bool) {
	fd, err := openNoEINTR(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, unix.ENOENT) {
			return "", false
		}
		return GitOpOther, true
	}
	defer unix.Close(fd)

	var opened unix.Stat_t
	if err := fstatNoEINTR(fd, &opened); err != nil || opened.Mode&unix.S_IFMT != unix.S_IFREG {
		return GitOpOther, true
	}
	width := 0
	switch objectFormat {
	case ObjectFormatSHA1:
		width = 40
	case ObjectFormatSHA256:
		width = 64
	default:
		return GitOpOther, true
	}
	maxCommits := 1
	if operation == GitOpMerge {
		maxCommits = 64
	}
	if limits.MaxRecords < maxCommits {
		maxCommits = limits.MaxRecords
	}
	limit := int64((width + 1) * maxCommits)
	if int64(limits.MaxStdoutBytes) < limit {
		limit = int64(limits.MaxStdoutBytes)
	}
	if opened.Size <= 0 || opened.Size > limit {
		return GitOpOther, true
	}
	data, err := readAllFD(fd, limit+1)
	if err != nil || int64(len(data)) != opened.Size || !utf8.Valid(data) {
		return GitOpOther, true
	}
	text := string(data)
	body, hasNewline := strings.CutSuffix(text, "\n")
	if !hasNewline {
		return GitOpOther, true
	}
	for _, entry := range strings.Split(body, "\n") {
		if len(entry) != width {
			return GitOpOther, true
		}
		oid, err := ParseGitOid(entry)
		if err != nil {
			return GitOpOther, true
		}
		out, perr := runOp(ctx, cwd, GitProbeOp{Kind: OpCatFileBatchCheck, Oid: oid}, limits)
		if perr != nil {
			return GitOpOther, true
		}
		presence, cerr := classifyBatchCheckOutput(out, oid)
		if cerr != nil || presence != batchCommit {
			return GitOpOther, true
		}
	}
	var after unix.Stat_t
	if err := lstatNoEINTR(path, &after); err != nil {
		return GitOpOther, true
	}
	if opened.Dev != after.Dev || opened.Ino != after.Ino ||
		opened.Mode != after.Mode || opened.Size != after.Size ||
		opened.Mtim != after.Mtim || opened.Ctim != after.Ctim {
		return GitOpOther, true
	}
	return operation, true
}

func equalOptOid(a, b *GitOid) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return *a == *b
}

func filesystemIdentity(path string) (FilesystemIdentity, *ProbeUnavailableError) {
	var st unix.Stat_t
	var err error
	for {
		err = unix.Stat(path, &st)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		return FilesystemIdentity{}, &ProbeUnavailableError{Reason: mapErrno(err)}
	}
	return FilesystemIdentity{Device: st.Dev, Inode: st.Ino}, nil
}

func readRegularNoFollowBounded(path string, maxBytes int64) ([]byte, *ProbeUnavailableError) {
	fd, err := openNoEINTR(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &ProbeUnavailableError{Reason: mapErrno(err)}
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := fstatNoEINTR(fd, &st); err != nil {
		return nil, &ProbeUnavailableError{Reason: mapErrno(err)}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	if st.Size < 0 || st.Size > maxBytes {
		return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	data, err := readAllFD(fd, maxBytes+1)
	if err != nil {
		return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	if int64(len(data)) > maxBytes {
		return nil, &ProbeUnavailableError{Reason: ReasonCorruptAdminMetadata}
	}
	return data, nil
}

func readAllFD(fd int, limit int64) ([]byte, error) {
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := unix.Read(fd, buf)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if n == 0 {
			return out, nil
		}
		out = append(out, buf[:n]...)
		if int64(len(out)) > limit {
			return out, io.ErrShortBuffer
		}
	}
}

func mapFSError(err error) ProbeUnavailableReason {
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, unix.ENOENT) {
		return ReasonPathMissing
	}
	return ReasonPermissionDenied
}

func mapErrno(err error) ProbeUnavailableReason {
	if errors.Is(err, unix.ENOENT) {
		return ReasonPathMissing
	}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) {
		return ReasonCorruptAdminMetadata
	}
	return ReasonPermissionDenied
}

func openNoEINTR(path string, flags int, mode uint32) (int, error) {
	for {
		fd, err := unix.Open(path, flags, mode)
		if !errors.Is(err, unix.EINTR) {
			return fd, err
		}
	}
}

func fstatNoEINTR(fd int, st *unix.Stat_t) error {
	for {
		err := unix.Fstat(fd, st)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func fstatatNoEINTR(dirFD int, name string, st *unix.Stat_t, flags int) error {
	for {
		err := unix.Fstatat(dirFD, name, st, flags)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func lstatNoEINTR(path string, st *unix.Stat_t) error {
	for {
		err := unix.Lstat(path, st)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}
