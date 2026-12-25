package codex

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"evertrace/internal/adapter"
	hwcodex "evertrace/internal/hostwire/codex"
	"evertrace/internal/security"

	"github.com/ncruces/go-sqlite3"
	"golang.org/x/sys/unix"
)

const (
	// MaxSessionIndexBytes caps `<codex_home>/session_index.jsonl` reads at 4 MiB.
	MaxSessionIndexBytes int64 = 4 * 1024 * 1024

	stateDBBusyTimeoutMs = 100
	stateDBBatchSize     = 200
)

var (
	// ErrInvalidSessionMetadata indicates an unsupported or malformed Codex rollout
	// path, basename, or session_meta header.
	ErrInvalidSessionMetadata = errors.New("codex: unsupported native session metadata")

	// ErrWalkUnsupported indicates an unexpected entry shape inside a Codex sessions root.
	ErrWalkUnsupported = errors.New("codex: unsupported sessions directory layout")
)

// SessionGitState distinguishes absent, explicit null, and populated `payload.git`.
type SessionGitState uint8

const (
	SessionGitMissing SessionGitState = iota
	SessionGitNull
	SessionGitPresent
)

// SessionGit captures the three-state `session_meta.payload.git` field.
type SessionGit struct {
	State         SessionGitState
	CommitHash    string
	Branch        string
	RepositoryURL string
}

// UnmarshalJSON distinguishes explicit JSON `null` from a JSON object.
func (g *SessionGit) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*g = SessionGit{State: SessionGitNull}
		return nil
	}
	var obj struct {
		CommitHash    *string `json:"commit_hash"`
		Branch        *string `json:"branch"`
		RepositoryURL *string `json:"repository_url"`
	}
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return err
	}
	*g = SessionGit{
		State:         SessionGitPresent,
		CommitHash:    derefStr(obj.CommitHash),
		Branch:        derefStr(obj.Branch),
		RepositoryURL: derefStr(obj.RepositoryURL),
	}
	return nil
}

// SessionMetaRecord is the line-1 header of a Codex rollout JSONL transcript.
type SessionMetaRecord struct {
	Timestamp  string             `json:"timestamp"`
	RecordType string             `json:"type"`
	Payload    SessionMetaPayload `json:"payload"`
}

// SessionMetaPayload captures known header metadata while ignoring unknown
// fields for forward compatibility with newer Codex builds.
type SessionMetaPayload struct {
	ID             string          `json:"id"`
	SessionID      *string         `json:"session_id"`
	Cwd            *string         `json:"cwd"`
	Originator     *string         `json:"originator"`
	ModelProvider  *string         `json:"model_provider"`
	Git            SessionGit      `json:"git"`
	Source         json.RawMessage `json:"source"`
	ThreadSource   *string         `json:"thread_source"`
	ParentThreadID *string         `json:"parent_thread_id"`
	AgentNickname  *string         `json:"agent_nickname"`
	AgentRole      *string         `json:"agent_role"`
}

// IsSubagent reports whether the rollout header marks this thread as a subagent.
func (p *SessionMetaPayload) IsSubagent() bool {
	if p.ThreadSource != nil && *p.ThreadSource == "subagent" {
		return true
	}
	if p.ParentThreadID != nil && strings.TrimSpace(*p.ParentThreadID) != "" {
		return true
	}
	return jsonSourceIsSubagent(p.Source)
}

// AgentLabel returns the formatted agent nickname/role label, if any.
func (p *SessionMetaPayload) AgentLabel() string {
	return formatAgentLabel(derefStr(p.AgentNickname), derefStr(p.AgentRole))
}

func jsonSourceIsSubagent(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return false
	}
	switch trimmed[0] {
	case '{':
		var m map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &m); err == nil {
			_, ok := m["subagent"]
			return ok
		}
	case '"':
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return s == "subagent" || strings.Contains(s, `"subagent"`)
		}
	}
	return false
}

func formatAgentLabel(nickname, role string) string {
	nick := strings.TrimSpace(nickname)
	r := strings.TrimSpace(role)
	switch {
	case nick != "" && r != "" && !strings.EqualFold(nick, r):
		return nick + " (" + r + ")"
	case nick != "":
		return nick
	case r != "":
		return r
	default:
		return ""
	}
}

// NativeSessionPath validates a lexical absolute Codex transcript path of the
// form `<root>/YYYY/MM/DD/rollout-<ts>-<thread>[_<rollout>].jsonl` where the
// basename of `<root>` is `"sessions"`.
func NativeSessionPath(transcript string) (rootDir, relPath string, err error) {
	parts, err := security.ValidateLexicalAbsolutePath(transcript)
	if err != nil || len(parts) < 5 {
		return "", "", ErrInvalidSessionMetadata
	}
	n := len(parts)
	rootName := parts[n-5]
	year := parts[n-4]
	month := parts[n-3]
	day := parts[n-2]
	base := parts[n-1]

	if rootName != "sessions" ||
		!isASCIIWidthDigits(year, 4) ||
		!isASCIIWidthDigits(month, 2) ||
		!isASCIIWidthDigits(day, 2) {
		return "", "", ErrInvalidSessionMetadata
	}
	if _, _, err := RolloutIDsFromName(base); err != nil {
		return "", "", ErrInvalidSessionMetadata
	}
	rootDir = "/" + strings.Join(parts[:n-4], "/")
	relPath = year + "/" + month + "/" + day + "/" + base
	return rootDir, relPath, nil
}

// CanonicalizeTranscript implements adapter.SessionAdapter.
func (*Adapter) CanonicalizeTranscript(absPath string) (adapter.TranscriptLocator, error) {
	rootDir, relPath, err := NativeSessionPath(absPath)
	if err != nil {
		return adapter.TranscriptLocator{}, err
	}
	thread, _, err := RolloutIDsFromName(filepath.Base(relPath))
	if err != nil {
		return adapter.TranscriptLocator{}, err
	}
	return adapter.TranscriptLocator{
		RootDir:        rootDir,
		RelPath:        relPath,
		WitnessRelPath: relPath,
		SessionID:      thread,
	}, nil
}

// RolloutIDsFromName parses `rollout-<YYYY-MM-DDTHH-MM-SS>-<thread>[_<rollout>].jsonl`
// returning `(thread, rollout)`. When the optional suffix is absent, `rollout == thread`.
func RolloutIDsFromName(name string) (thread, rollout string, err error) {
	core, ok := strings.CutPrefix(name, "rollout-")
	if !ok {
		return "", "", ErrInvalidSessionMetadata
	}
	core, ok = strings.CutSuffix(core, ".jsonl")
	if !ok {
		return "", "", ErrInvalidSessionMetadata
	}
	if len(core) < 20 || !validRolloutTimestamp(core[:19]) || core[19] != '-' {
		return "", "", ErrInvalidSessionMetadata
	}
	ids := core[20:]
	if t, r, hasSep := strings.Cut(ids, "_"); hasSep {
		thread, rollout = t, r
	} else {
		thread, rollout = ids, ids
	}
	if !IsNativeUUID(thread) || !IsNativeUUID(rollout) {
		return "", "", ErrInvalidSessionMetadata
	}
	return thread, rollout, nil
}

// SessionIDFromName extracts the thread UUID from a Codex rollout basename.
func SessionIDFromName(name string) (string, error) {
	thread, _, err := RolloutIDsFromName(name)
	return thread, err
}

// SourceInstanceID formats the physical rollout instance identifier.
func SourceInstanceID(thread, rollout string) string {
	return "session-rollout:" + thread + ":" + rollout
}

// IsNativeUUID validates a strict 36-byte lowercase hyphenated UUID.
func IsNativeUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		b := value[i]
		switch i {
		case 8, 13, 18, 23:
			if b != '-' {
				return false
			}
		default:
			if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
				return false
			}
		}
	}
	return true
}

func validRolloutTimestamp(value string) bool {
	if len(value) != 19 {
		return false
	}
	for i := 0; i < 19; i++ {
		b := value[i]
		switch i {
		case 4, 7, 13, 16:
			if b != '-' {
				return false
			}
		case 10:
			if b != 'T' {
				return false
			}
		default:
			if b < '0' || b > '9' {
				return false
			}
		}
	}
	year, errY := strconv.Atoi(value[0:4])
	month, errMo := strconv.Atoi(value[5:7])
	day, errD := strconv.Atoi(value[8:10])
	hour, errH := strconv.Atoi(value[11:13])
	minute, errMi := strconv.Atoi(value[14:16])
	second, errS := strconv.Atoi(value[17:19])
	if errY != nil || errMo != nil || errD != nil || errH != nil || errMi != nil || errS != nil {
		return false
	}
	var days int
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		days = 31
	case 4, 6, 9, 11:
		days = 30
	case 2:
		if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
			days = 29
		} else {
			days = 28
		}
	default:
		return false
	}
	return day >= 1 && day <= days && hour < 24 && minute < 60 && second < 60
}

func isASCIIWidthDigits(s string, width int) bool {
	if len(s) != width {
		return false
	}
	for i := 0; i < width; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// ParseSessionHeader strictly validates line 1 of a Codex rollout JSONL file
// against the expected basename thread UUID while ignoring unknown payload keys.
func ParseSessionHeader(name string, line []byte) (*SessionMetaRecord, error) {
	thread, _, err := RolloutIDsFromName(name)
	if err != nil {
		return nil, err
	}
	var header SessionMetaRecord
	if err := json.Unmarshal(line, &header); err != nil {
		return nil, ErrInvalidSessionMetadata
	}
	if header.RecordType != "session_meta" || header.Payload.ID != thread {
		return nil, ErrInvalidSessionMetadata
	}
	if header.Payload.SessionID != nil && !IsNativeUUID(*header.Payload.SessionID) {
		return nil, ErrInvalidSessionMetadata
	}
	return &header, nil
}

// WalkPage implements adapter.SessionAdapter for Codex `YYYY/MM/DD/rollout-*.jsonl`.
func (*Adapter) WalkPage(
	root *security.ConfinedRoot,
	_ string,
	after string,
	limit int,
	budget adapter.WalkBudget,
) (adapter.WalkPageResult, error) {
	if root == nil {
		return adapter.WalkPageResult{Unavailable: true}, ErrWalkUnsupported
	}
	if limit <= 0 {
		return adapter.WalkPageResult{Exhausted: true}, nil
	}
	ctx := context.Background()
	var cancel context.CancelFunc
	if !budget.Deadline.IsZero() {
		ctx, cancel = context.WithDeadline(ctx, budget.Deadline)
		defer cancel()
	}
	maxEntries := budget.MaxEntries
	if maxEntries <= 0 {
		maxEntries = 4096
	}
	seenEntries := 0
	listDir := func(rel string) ([]security.DirectoryEntry, error) {
		remaining := maxEntries - seenEntries
		if remaining <= 0 {
			return nil, security.ErrLimitExceeded
		}
		entries, err := root.ListDirectory(ctx, rel, remaining)
		if err != nil {
			return nil, err
		}
		seenEntries += len(entries)
		return entries, nil
	}

	var res adapter.WalkPageResult
	years, err := listDir("")
	if err != nil {
		return res, err
	}
	for _, year := range years {
		if year.Type != security.EntryDirectory || !isASCIIWidthDigits(year.Name, 4) {
			return res, ErrWalkUnsupported
		}
		if completedDirectory(year.Name, after) {
			continue
		}
		months, err := listDir(year.Name)
		if err != nil {
			return res, err
		}
		for _, month := range months {
			if month.Type != security.EntryDirectory || !isASCIIWidthDigits(month.Name, 2) {
				return res, ErrWalkUnsupported
			}
			monthPath := year.Name + "/" + month.Name
			if completedDirectory(monthPath, after) {
				continue
			}
			days, err := listDir(monthPath)
			if err != nil {
				return res, err
			}
			for _, day := range days {
				if day.Type != security.EntryDirectory || !isASCIIWidthDigits(day.Name, 2) {
					return res, ErrWalkUnsupported
				}
				dayPath := monthPath + "/" + day.Name
				if completedDirectory(dayPath, after) {
					continue
				}
				files, err := listDir(dayPath)
				if err != nil {
					return res, err
				}
				for i, file := range files {
					if file.Type != security.EntryFile {
						return res, ErrWalkUnsupported
					}
					rel := dayPath + "/" + file.Name
					if after != "" && rel <= after {
						continue
					}
					if _, _, err := RolloutIDsFromName(file.Name); err != nil {
						res.Unavailable = true
						res.NextCursor = rel
						continue
					}
					res.Entries = append(res.Entries, adapter.WalkEntry{
						RelPath: rel,
						FileID:  file.Identity,
					})
					if i == len(files)-1 {
						res.NextCursor = dayPath + "/"
					} else {
						res.NextCursor = rel
					}
					if len(res.Entries) >= limit {
						return res, nil
					}
				}
			}
		}
	}
	res.Exhausted = true
	return res, nil
}

func completedDirectory(dir, after string) bool {
	if after == "" || dir >= after {
		return false
	}
	tail, ok := strings.CutPrefix(after, dir)
	if !ok {
		return true
	}
	return tail == "/" || !strings.HasPrefix(tail, "/")
}

// ReadHeader implements adapter.SessionAdapter.
func (*Adapter) ReadHeader(
	root *security.ConfinedRoot,
	_ string,
	relPath string,
	id security.FileIdentity,
) (adapter.SessionCandidate, error) {
	if root == nil {
		return adapter.SessionCandidate{}, ErrInvalidSessionMetadata
	}
	parts, err := security.ValidateStrictRelativePath(relPath)
	if err != nil || len(parts) != 4 ||
		!isASCIIWidthDigits(parts[0], 4) ||
		!isASCIIWidthDigits(parts[1], 2) ||
		!isASCIIWidthDigits(parts[2], 2) {
		return adapter.SessionCandidate{}, ErrInvalidSessionMetadata
	}
	name := parts[3]
	thread, rollout, err := RolloutIDsFromName(name)
	if err != nil {
		return adapter.SessionCandidate{}, err
	}
	remaining := MaxRecordBytes + 1
	line, err := root.ReadFirstRecord(context.Background(), relPath, id, MaxRecordBytes, &remaining)
	if err != nil {
		return adapter.SessionCandidate{}, err
	}
	header, err := ParseSessionHeader(name, line)
	if err != nil {
		return adapter.SessionCandidate{}, err
	}

	var startedAt *int64
	if ts, ok := hwcodex.SourceTimeUs(header.Timestamp); ok {
		startedAt = &ts
	}
	title := ""
	if label := header.Payload.AgentLabel(); label != "" {
		title = security.SanitizeMetadataTitle(label)
	}
	cand := adapter.SessionCandidate{
		SessionID:        thread,
		SourceInstanceID: SourceInstanceID(thread, rollout),
		SourceFormat:     SourceFormat,
		LayoutRevision:   LayoutRevision,
		RelPath:          relPath,
		FileID:           id,
		MetadataLength:   int64(len(line)) + 1, // includes terminating '\n'
		Fingerprint:      SessionSourceFingerprint(id),
		SourceRevision:   SessionSourceRevision(id),
		WorkspaceHint:    derefStr(header.Payload.Cwd),
		Title:            title,
		StartedAtUS:      startedAt,
		IsSubagent:       header.Payload.IsSubagent(),
	}
	if header.Payload.Git.State == SessionGitPresent {
		cand.GitCommitHash = header.Payload.Git.CommitHash
		cand.GitBranch = header.Payload.Git.Branch
		cand.GitRepositoryURL = header.Payload.Git.RepositoryURL
	}
	return cand, nil
}

// SessionSourceFingerprint computes the deterministic SHA-256 hex identity of a
// file stat stamp (`dev:ino:size:mtime_s:mtime_ns:ctime_s:ctime_ns`).
func SessionSourceFingerprint(id security.FileIdentity) string {
	raw := fmt.Sprintf("%d:%d:%d:%d:%d:%d:%d",
		id.Dev, id.Ino, id.Size, id.MtimeSec, id.MtimeNsec, id.CtimeSec, id.CtimeNsec)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// SessionSourceRevision computes the initial SHA-256 hex file identity (`dev:ino`).
func SessionSourceRevision(id security.FileIdentity) string {
	raw := fmt.Sprintf("%d:%d", id.Dev, id.Ino)
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// ThreadTitle holds display-only title and subagent metadata enriched from
// `<codex_home>/session_index.jsonl` and `<codex_home>/state_5.sqlite`.
type ThreadTitle struct {
	Title      string
	IsSubagent bool
}

// EnrichBatch implements adapter.SessionAdapter.
func (a *Adapter) EnrichBatch(ctx context.Context, rootPath string, batch []adapter.SessionCandidate) {
	if len(batch) == 0 || rootPath == "" {
		return
	}
	ids := make([]string, len(batch))
	for i := range batch {
		ids[i] = batch[i].SessionID
	}
	titles := a.fetchThreadTitles(ctx, rootPath, ids)
	for i := range batch {
		info, ok := titles[batch[i].SessionID]
		if !ok {
			continue
		}
		if info.IsSubagent {
			batch[i].IsSubagent = true
		}
		if info.Title != "" {
			if sanitized := security.SanitizeMetadataTitle(info.Title); sanitized != "" {
				batch[i].Title = sanitized
			}
		}
	}
}

// FetchThreadTitles performs a best-effort read-only lookup of Codex thread
// titles and subagent flags from `<sessionsRoot>/../session_index.jsonl` and
// `<sessionsRoot>/../state_5.sqlite`. Display-only metadata; never grants
// trust, workspace, or import authority.
func FetchThreadTitles(ctx context.Context, sessionsRoot string, threadIDs []string) map[string]ThreadTitle {
	var a Adapter
	defer a.Close()
	return a.fetchThreadTitles(ctx, sessionsRoot, threadIDs)
}

func (a *Adapter) fetchThreadTitles(ctx context.Context, sessionsRoot string, threadIDs []string) map[string]ThreadTitle {
	results := make(map[string]ThreadTitle)
	if sessionsRoot == "" {
		return results
	}
	if ctx == nil {
		ctx = context.Background()
	}
	wantedSet := make(map[string]struct{}, len(threadIDs))
	for _, id := range threadIDs {
		if IsNativeUUID(id) {
			wantedSet[id] = struct{}{}
		}
	}
	if len(wantedSet) == 0 {
		return results
	}
	codexHome := filepath.Dir(sessionsRoot)
	if codexHome == "" || codexHome == sessionsRoot {
		return results
	}
	uid := uint32(os.Geteuid())

	explicitNames := loadSessionIndexNames(codexHome, uid, wantedSet)
	for id, name := range explicitNames {
		results[id] = ThreadTitle{Title: name}
	}
	a.loadStateDBTitles(ctx, codexHome, wantedSet, explicitNames, results)
	return results
}

func loadSessionIndexNames(codexHome string, uid uint32, wanted map[string]struct{}) map[string]string {
	names := make(map[string]string)
	indexPath := filepath.Join(codexHome, "session_index.jsonl")
	if _, err := security.ValidateLexicalAbsolutePath(indexPath); err != nil {
		return names
	}
	var st unix.Stat_t
	if err := unix.Fstatat(unix.AT_FDCWD, indexPath, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return names
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != uid || st.Size < 0 || st.Size > MaxSessionIndexBytes {
		return names
	}
	fd, err := unix.Open(indexPath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return names
	}
	f := os.NewFile(uintptr(fd), indexPath)
	defer f.Close()

	var opened unix.Stat_t
	if err := unix.Fstat(fd, &opened); err != nil {
		return names
	}
	if opened.Mode&unix.S_IFMT != unix.S_IFREG || opened.Uid != uid || opened.Size < 0 || opened.Size > MaxSessionIndexBytes {
		return names
	}

	type indexLine struct {
		ID         *string `json:"id"`
		ThreadName *string `json:"thread_name"`
	}
	lr := io.LimitReader(f, MaxSessionIndexBytes+1)
	r := bufio.NewReaderSize(lr, 32*1024)
	var totalRead int64
	for {
		line, err := r.ReadBytes('\n')
		totalRead += int64(len(line))
		if totalRead > MaxSessionIndexBytes {
			return make(map[string]string)
		}
		if len(line) > 0 {
			var parsed indexLine
			if json.Unmarshal(line, &parsed) == nil && parsed.ID != nil && parsed.ThreadName != nil {
				id := *parsed.ID
				name := strings.TrimSpace(*parsed.ThreadName)
				if name != "" {
					if _, ok := wanted[id]; ok {
						names[id] = name
					}
				}
			}
		}
		if err != nil {
			break
		}
	}
	return names
}

func (a *Adapter) loadStateDBTitles(
	ctx context.Context,
	codexHome string,
	wanted map[string]struct{},
	explicitNames map[string]string,
	results map[string]ThreadTitle,
) {
	dbPath := filepath.Join(codexHome, "state_5.sqlite")
	pool, err := a.stateDBPool(dbPath)
	if err != nil {
		return
	}
	wantedIDs := make([]string, 0, len(wanted))
	for id := range wanted {
		wantedIDs = append(wantedIDs, id)
	}
	sort.Strings(wantedIDs)

	_ = pool.WithConn(ctx, func(conn *sqlite3.Conn) error {
		cols := inspectThreadsColumns(conn)
		if !cols["id"] {
			return nil
		}
		colOrEmpty := func(name string) string {
			if cols[name] {
				return "COALESCE(" + name + ", '')"
			}
			return "''"
		}
		for start := 0; start < len(wantedIDs); start += stateDBBatchSize {
			end := start + stateDBBatchSize
			if end > len(wantedIDs) {
				end = len(wantedIDs)
			}
			chunk := wantedIDs[start:end]
			placeholders := make([]string, len(chunk))
			for i := range chunk {
				placeholders[i] = "?" + strconv.Itoa(i+1)
			}
			query := fmt.Sprintf(
				"SELECT id, %s, %s, %s, %s, %s, %s, %s FROM threads WHERE id IN (%s)",
				colOrEmpty("name"),
				colOrEmpty("title"),
				colOrEmpty("first_user_message"),
				colOrEmpty("agent_nickname"),
				colOrEmpty("agent_role"),
				colOrEmpty("thread_source"),
				colOrEmpty("source"),
				strings.Join(placeholders, ","),
			)
			stmt, _, err := conn.Prepare(query)
			if err != nil {
				return nil
			}
			for i, id := range chunk {
				if err := stmt.BindText(i+1, id); err != nil {
					_ = stmt.Close()
					return nil
				}
			}
			for stmt.Step() {
				id := stmt.ColumnText(0)
				name := stmt.ColumnText(1)
				title := stmt.ColumnText(2)
				firstMsg := stmt.ColumnText(3)
				nick := stmt.ColumnText(4)
				role := stmt.ColumnText(5)
				threadSource := stmt.ColumnText(6)
				source := stmt.ColumnText(7)

				isSubagent := strings.TrimSpace(threadSource) == "subagent" || strings.Contains(source, `"subagent"`)
				explicit := explicitNames[id]
				if explicit == "" {
					explicit = strings.TrimSpace(name)
				}
				fallback := strings.TrimSpace(title)
				if fallback == "" {
					fallback = strings.TrimSpace(firstMsg)
				}
				agent := formatAgentLabel(nick, role)

				var finalTitle string
				switch {
				case explicit != "":
					finalTitle = explicit
				case fallback != "" && isSubagent && agent != "":
					finalTitle = agent + " · " + fallback
				case fallback != "":
					finalTitle = fallback
				case isSubagent && agent != "":
					finalTitle = agent
				}
				results[id] = ThreadTitle{
					Title:      finalTitle,
					IsSubagent: isSubagent,
				}
			}
			_ = stmt.Close()
		}
		return nil
	})
}

func inspectThreadsColumns(conn *sqlite3.Conn) map[string]bool {
	cols := make(map[string]bool)
	stmt, _, err := conn.Prepare("PRAGMA table_info(threads)")
	if err != nil {
		return cols
	}
	defer stmt.Close()
	for stmt.Step() {
		cols[stmt.ColumnText(1)] = true
	}
	return cols
}
