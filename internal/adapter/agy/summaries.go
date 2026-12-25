package agy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"

	"evertrace/internal/adapter"
	hwagy "evertrace/internal/hostwire/agy"
	"evertrace/internal/hostwire/codex"
	"evertrace/internal/security"
	"evertrace/internal/sqliteutil"

	"github.com/ncruces/go-sqlite3"
)

const (
	// DefaultSummaryPoolCapacity matches Rust SUMMARY_POOL_CAPACITY (4).
	DefaultSummaryPoolCapacity = 4
	summaryBusyTimeoutMs       = 100
	summaryBatchSize           = 200
	maxProjectIDBytes          = 128
	maxProjectFileBytes        = 1024 * 1024
	// MaxAncestorHops caps parent_conversation_id title chasing at 16 hops.
	MaxAncestorHops = 16
)

var worktreeAppDirs = [3]string{"antigravity", "antigravity-cli", "antigravity-ide"}

var (
	ErrSummaryUnsafePath       = errors.New("agy: unsafe conversation_summaries.db path or permissions")
	ErrSummaryInvalidProjectID = errors.New("agy: invalid project_id")
	ErrSummaryInvalidFormat    = errors.New("agy: invalid project json format")
	ErrSummaryDatabase         = errors.New("agy: conversation_summaries.db query failed")
	ErrSummaryIO               = errors.New("agy: summary I/O error")
)

// ConversationSummary holds the metadata fetched for one AGY conversation from
// `<app_data_dir>/conversation_summaries.db`.
type ConversationSummary struct {
	ConversationID       string
	WorkspaceURIs        []string
	ProjectID            string
	ParentConversationID string
	NestingDepth         uint32
	Title                string
	Preview              string
	AgentName            string
	ResolvedTitle        string
}

// HasParentSession reports whether this conversation is a subagent/child
// session (`parent_conversation_id != ""` OR `nesting_depth > 0`).
func (s ConversationSummary) HasParentSession() bool {
	return s.ParentConversationID != "" || s.NestingDepth > 0
}

type summaryPoolEntry struct {
	dbPath string
	pool   *sqliteutil.PooledRO
}

// SummaryPool manages a bounded LRU pool of validated read-only
// `sqliteutil.PooledRO` handles for AGY `conversation_summaries.db` files.
type SummaryPool struct {
	mu      sync.Mutex
	maxDBs  int
	closed  bool
	entries []*summaryPoolEntry // most-recently-used at the back
}

// NewSummaryPool creates a bounded summary database pool (capacity defaults to 4).
func NewSummaryPool(capacity int) *SummaryPool {
	if capacity <= 0 {
		capacity = DefaultSummaryPoolCapacity
	}
	return &SummaryPool{
		maxDBs:  capacity,
		entries: make([]*summaryPoolEntry, 0, capacity),
	}
}

// Close closes all pooled SQLite read-only handles.
func (p *SummaryPool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	entries := p.entries
	p.entries = nil
	p.mu.Unlock()

	var firstErr error
	for _, e := range entries {
		if err := e.pool.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (p *SummaryPool) getOrCreate(dbPath string) (*sqliteutil.PooledRO, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, sqliteutil.ErrPoolClosed
	}
	for i, e := range p.entries {
		if e.dbPath == dbPath {
			// Move to back (MRU).
			if i != len(p.entries)-1 {
				copy(p.entries[i:], p.entries[i+1:])
				p.entries[len(p.entries)-1] = e
			}
			return e.pool, nil
		}
	}
	pool, err := sqliteutil.OpenPooledRO(dbPath, p.maxDBs, summaryBusyTimeoutMs)
	if err != nil {
		return nil, err
	}
	if len(p.entries) >= p.maxDBs {
		evicted := p.entries[0]
		copy(p.entries, p.entries[1:])
		p.entries = p.entries[:len(p.entries)-1]
		_ = evicted.pool.Close()
	}
	p.entries = append(p.entries, &summaryPoolEntry{dbPath: dbPath, pool: pool})
	return pool, nil
}

func (p *SummaryPool) evict(dbPath string) {
	p.mu.Lock()
	var evicted *sqliteutil.PooledRO
	for i, e := range p.entries {
		if e.dbPath == dbPath {
			evicted = e.pool
			copy(p.entries[i:], p.entries[i+1:])
			p.entries = p.entries[:len(p.entries)-1]
			break
		}
	}
	p.mu.Unlock()
	if evicted != nil {
		_ = evicted.Close()
	}
}

// SummaryDBPathForBrainRoot returns `<brain_root>/../conversation_summaries.db`.
func SummaryDBPathForBrainRoot(brainRoot string) (string, error) {
	norm, ok := codex.NormalizeLexicalAbsolute(brainRoot)
	if !ok {
		return "", ErrSummaryUnsafePath
	}
	appDir := filepath.Dir(norm)
	if appDir == norm || appDir == "" {
		return "", ErrSummaryUnsafePath
	}
	return filepath.Join(appDir, "conversation_summaries.db"), nil
}

// FetchForBrainRoot queries `<brain_root>/../conversation_summaries.db` using
// the pooled read-only `sqliteutil.PooledRO` reader.
//
// Returns `(nil, nil)` (and evicts any stale pool entry) when the DB file does
// not exist. Fails closed with `ErrSummaryUnsafePath` on symlinks, wrong UID,
// or group/world-writable permissions on the DB, `-wal`, `-shm`, or parent dir.
func (p *SummaryPool) FetchForBrainRoot(
	ctx context.Context,
	brainRoot string,
	conversationIDs []string,
) (map[string]ConversationSummary, error) {
	dbPath, err := SummaryDBPathForBrainRoot(brainRoot)
	if err != nil {
		return nil, err
	}
	return p.Fetch(ctx, dbPath, conversationIDs)
}

// Fetch queries a specific `conversation_summaries.db` path read-only via the pool.
func (p *SummaryPool) Fetch(
	ctx context.Context,
	dbPath string,
	conversationIDs []string,
) (map[string]ConversationSummary, error) {
	norm, ok := codex.NormalizeLexicalAbsolute(dbPath)
	if !ok {
		return nil, ErrSummaryUnsafePath
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Pre-validate DB existence and safety via sqliteutil.WALSHMStamp so missing
	// DB cleanly returns (nil, nil) and evicts any stale handle.
	if _, err := sqliteutil.WALSHMStamp(norm); err != nil {
		p.evict(norm)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if errors.Is(err, sqliteutil.ErrUnsafePath) {
			return nil, ErrSummaryUnsafePath
		}
		return nil, fmt.Errorf("%w: %v", ErrSummaryIO, err)
	}

	runOnce := func() (map[string]ConversationSummary, error) {
		pool, err := p.getOrCreate(norm)
		if err != nil {
			if errors.Is(err, sqliteutil.ErrUnsafePath) {
				return nil, ErrSummaryUnsafePath
			}
			return nil, fmt.Errorf("%w: %v", ErrSummaryDatabase, err)
		}
		var out map[string]ConversationSummary
		err = pool.WithConn(ctx, func(conn *sqlite3.Conn) error {
			var qErr error
			out, qErr = querySummariesOnConn(conn, conversationIDs)
			return qErr
		})
		if err != nil {
			return nil, err
		}
		return out, nil
	}

	res, err := runOnce()
	if err == nil {
		return res, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		p.evict(norm)
		return nil, nil
	}
	if errors.Is(err, sqliteutil.ErrUnsafePath) {
		p.evict(norm)
		return nil, ErrSummaryUnsafePath
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// Retry once on transient/stale SQLite DB error after evicting the pool entry.
	p.evict(norm)
	res, err = runOnce()
	if err == nil {
		return res, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		p.evict(norm)
		return nil, nil
	}
	if errors.Is(err, sqliteutil.ErrUnsafePath) {
		p.evict(norm)
		return nil, ErrSummaryUnsafePath
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return nil, fmt.Errorf("%w: %v", ErrSummaryDatabase, err)
}

type summaryColumns struct {
	hasTitle     bool
	hasPreview   bool
	hasAgentName bool
}

func probeSummaryColumns(conn *sqlite3.Conn) summaryColumns {
	var cols summaryColumns
	stmt, _, err := conn.Prepare(`PRAGMA table_info(conversation_summaries)`)
	if err != nil {
		return cols
	}
	defer stmt.Close()
	for stmt.Step() {
		switch stmt.ColumnText(1) {
		case "title":
			cols.hasTitle = true
		case "preview":
			cols.hasPreview = true
		case "agent_name":
			cols.hasAgentName = true
		}
	}
	return cols
}

func querySummariesOnConn(conn *sqlite3.Conn, conversationIDs []string) (map[string]ConversationSummary, error) {
	cols := probeSummaryColumns(conn)
	results, err := fetchSummariesRaw(conn, cols, conversationIDs)
	if err != nil {
		return nil, err
	}
	if err := resolveAncestorTitles(conn, cols, results); err != nil {
		return nil, err
	}
	return results, nil
}

func fetchSummariesRaw(
	conn *sqlite3.Conn,
	cols summaryColumns,
	conversationIDs []string,
) (map[string]ConversationSummary, error) {
	results := make(map[string]ConversationSummary)
	if len(conversationIDs) == 0 {
		return results, nil
	}
	if len(conversationIDs) == 1 {
		id := conversationIDs[0]
		if !hwagy.ValidConversationUUID(id) {
			return results, nil
		}
		if err := fetchSummariesChunk(conn, cols, []string{id}, results); err != nil {
			return nil, err
		}
		return results, nil
	}

	seen := make(map[string]struct{}, len(conversationIDs))
	validIDs := make([]string, 0, len(conversationIDs))
	for _, id := range conversationIDs {
		if !hwagy.ValidConversationUUID(id) {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		validIDs = append(validIDs, id)
	}
	sort.Strings(validIDs)

	for start := 0; start < len(validIDs); start += summaryBatchSize {
		end := min(start+summaryBatchSize, len(validIDs))
		if err := fetchSummariesChunk(conn, cols, validIDs[start:end], results); err != nil {
			return nil, err
		}
	}
	return results, nil
}

func bucketWidth(n int) int {
	switch {
	case n <= 1:
		return 1
	case n <= 4:
		return 4
	case n <= 16:
		return 16
	case n <= 64:
		return 64
	default:
		return summaryBatchSize
	}
}

func fetchSummariesChunk(
	conn *sqlite3.Conn,
	cols summaryColumns,
	chunk []string,
	results map[string]ConversationSummary,
) error {
	if len(chunk) == 0 {
		return nil
	}
	width := bucketWidth(len(chunk))
	var placeholders strings.Builder
	for i := 1; i <= width; i++ {
		if i > 1 {
			placeholders.WriteByte(',')
		}
		fmt.Fprintf(&placeholders, "?%d", i)
	}
	titleCol := "''"
	if cols.hasTitle {
		titleCol = "title"
	}
	previewCol := "''"
	if cols.hasPreview {
		previewCol = "preview"
	}
	agentCol := "''"
	if cols.hasAgentName {
		agentCol = "agent_name"
	}
	sql := fmt.Sprintf(
		"SELECT conversation_id, workspace_uris, project_id, "+
			"parent_conversation_id, nesting_depth, %s, %s, %s "+
			"FROM conversation_summaries WHERE conversation_id IN (%s)",
		titleCol, previewCol, agentCol, placeholders.String(),
	)

	stmt, _, err := conn.Prepare(sql)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for i := 0; i < width; i++ {
		val := chunk[0]
		if i < len(chunk) {
			val = chunk[i]
		}
		if err := stmt.BindText(i+1, val); err != nil {
			return err
		}
	}

	for stmt.Step() {
		convID := stmt.ColumnText(0)
		wsRaw := colOptText(stmt, 1)
		projID := colOptText(stmt, 2)
		parentID := colOptText(stmt, 3)
		var depth uint32
		if stmt.ColumnType(4) != sqlite3.NULL {
			if d := stmt.ColumnInt64(4); d > 0 {
				depth = uint32(d)
			}
		}
		title := colOptText(stmt, 5)
		preview := colOptText(stmt, 6)
		agentName := colOptText(stmt, 7)

		results[convID] = ConversationSummary{
			ConversationID:       convID,
			WorkspaceURIs:        parseWorkspaceURIsJSON(wsRaw),
			ProjectID:            projID,
			ParentConversationID: parentID,
			NestingDepth:         depth,
			Title:                title,
			Preview:              preview,
			AgentName:            agentName,
		}
	}
	return stmt.Err()
}

func colOptText(stmt *sqlite3.Stmt, col int) string {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return ""
	}
	return stmt.ColumnText(col)
}

func resolveAncestorTitles(
	conn *sqlite3.Conn,
	cols summaryColumns,
	results map[string]ConversationSummary,
) error {
	ancestors := make(map[string]ConversationSummary)
	frontier := make(map[string]struct{})
	for _, item := range results {
		if item.ParentConversationID != "" {
			if _, ok := results[item.ParentConversationID]; !ok {
				frontier[item.ParentConversationID] = struct{}{}
			}
		}
	}

	for hop := 0; hop < MaxAncestorHops && len(frontier) > 0; hop++ {
		ids := make([]string, 0, len(frontier))
		for id := range frontier {
			ids = append(ids, id)
		}
		fetched, err := fetchSummariesRaw(conn, cols, ids)
		if err != nil {
			return err
		}
		clear(frontier)
		for cid, summary := range fetched {
			if p := summary.ParentConversationID; p != "" && p != cid {
				_, inRes := results[p]
				_, inAnc := ancestors[p]
				if !inRes && !inAnc {
					frontier[p] = struct{}{}
				}
			}
			ancestors[cid] = summary
		}
	}

	for cid, item := range results {
		if !item.HasParentSession() {
			item.ResolvedTitle = firstNonEmpty(item.Title, item.Preview)
			results[cid] = item
			continue
		}

		cur := item.ParentConversationID
		rootTitle := ""
		visited := map[string]struct{}{cid: {}}
		for hop := 0; hop < MaxAncestorHops && cur != ""; hop++ {
			if _, seen := visited[cur]; seen {
				break
			}
			visited[cur] = struct{}{}
			node, ok := results[cur]
			if !ok {
				node, ok = ancestors[cur]
				if !ok {
					break
				}
			}
			if t := firstNonEmpty(node.Title, node.Preview); t != "" {
				rootTitle = t
			}
			cur = node.ParentConversationID
		}

		switch {
		case rootTitle != "" && item.AgentName != "":
			item.ResolvedTitle = rootTitle + " · " + item.AgentName
		case rootTitle != "":
			item.ResolvedTitle = rootTitle
		case item.AgentName != "":
			item.ResolvedTitle = item.AgentName
		default:
			item.ResolvedTitle = firstNonEmpty(item.Title, item.Preview)
		}
		results[cid] = item
	}
	return nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func parseWorkspaceURIsJSON(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
		return nil
	}
	return out
}

// ValidProjectID validates an AGY project identifier (`1..=128` ASCII
// `[A-Za-z0-9_-]`), preventing path traversal when reading `projects/<id>.json`.
func ValidProjectID(value string) bool {
	if len(value) == 0 || len(value) > maxProjectIDBytes {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '-' || b == '_') {
			return false
		}
	}
	return true
}

// IsEphemeralWorktreePath reports whether path lies inside an ephemeral AGY
// worktree directory (`.../.gemini/antigravity{,-cli,-ide}/worktrees/...`).
func IsEphemeralWorktreePath(path string) bool {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i := 0; i+2 < len(parts); i++ {
		if parts[i] == ".gemini" &&
			slices.Contains(worktreeAppDirs[:], parts[i+1]) &&
			parts[i+2] == "worktrees" {
			return true
		}
	}
	return false
}

// ResolveProjectFolderURIs performs a bounded, non-symlink, owner-validated
// read of `<geminiConfigDir>/projects/<projectID>.json` and returns decoded
// local workspace paths (`folderUri` / `gitFolder.folderUri`).
func ResolveProjectFolderURIs(geminiConfigDir, projectID string) ([]string, error) {
	if !ValidProjectID(projectID) {
		return nil, ErrSummaryInvalidProjectID
	}
	cfgNorm, ok := codex.NormalizeLexicalAbsolute(geminiConfigDir)
	if !ok {
		return nil, ErrSummaryUnsafePath
	}
	uid := currentUID()
	allowed := []uint32{uid}
	projectsDir := filepath.Join(cfgNorm, "projects")
	for _, dir := range []string{cfgNorm, projectsDir} {
		id, err := checkSafeOptionalDirBoundary(dir, allowed)
		if err != nil {
			return nil, mapSafeErrToSummaryErr(err)
		}
		if id == nil {
			return nil, nil
		}
	}
	projectFile := filepath.Join(projectsDir, projectID+".json")
	raw, _, exists, err := readSafeOptionalBoundedFile(projectFile, allowed, maxProjectFileBytes)
	if err != nil {
		return nil, mapSafeErrToSummaryErr(err)
	}
	if !exists {
		return nil, nil
	}
	paths, err := parseProjectJSONPaths(raw)
	if err != nil {
		return nil, ErrSummaryInvalidFormat
	}
	return paths, nil
}

func mapSafeErrToSummaryErr(err error) error {
	switch {
	case errors.Is(err, errSafeInvalidType), errors.Is(err, errSafeInvalidPerms), errors.Is(err, errSafeOversize):
		return ErrSummaryUnsafePath
	default:
		return ErrSummaryIO
	}
}

// ResolveSummaryWorkspacePaths resolves local workspace paths from a
// ConversationSummary, falling back to `<geminiConfigDir>/projects/<project_id>.json`
// whenever `workspace_uris` is empty or points exclusively to ephemeral AGY
// worktrees. Ephemeral paths are returned only as the final fallback.
func ResolveSummaryWorkspacePaths(summary ConversationSummary, geminiConfigDir string) []string {
	return ResolveSummaryWorkspacePathsCached(summary, geminiConfigDir, nil)
}

// ResolveSummaryWorkspacePathsCached resolves local workspace paths using an
// optional per-batch cache of decoded `projects/<id>.json` files.
func ResolveSummaryWorkspacePathsCached(
	summary ConversationSummary,
	geminiConfigDir string,
	projectCache map[string][]string,
) []string {
	nonEphemeral := make(map[string]struct{})
	ephemeral := make(map[string]struct{})
	for _, rawURI := range summary.WorkspaceURIs {
		p, ok := DecodeFileURI(rawURI)
		if !ok {
			p, ok = codex.NormalizeLexicalAbsolute(rawURI)
		}
		if !ok {
			continue
		}
		if IsEphemeralWorktreePath(p) {
			ephemeral[p] = struct{}{}
		} else {
			nonEphemeral[p] = struct{}{}
		}
	}
	if len(nonEphemeral) > 0 {
		return sortedKeys(nonEphemeral)
	}

	if geminiConfigDir != "" && summary.ProjectID != "" {
		if projectCache != nil {
			if cached, ok := projectCache[summary.ProjectID]; ok {
				if len(cached) > 0 {
					return slices.Clone(cached)
				}
			} else if fallback, err := ResolveProjectFolderURIs(geminiConfigDir, summary.ProjectID); err == nil {
				deduped := dedupeSorted(fallback)
				projectCache[summary.ProjectID] = deduped
				if len(deduped) > 0 {
					return slices.Clone(deduped)
				}
			}
		} else if fallback, err := ResolveProjectFolderURIs(geminiConfigDir, summary.ProjectID); err == nil && len(fallback) > 0 {
			return dedupeSorted(fallback)
		}
	}

	return sortedKeys(ephemeral)
}

func sortedKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(in))
	for _, s := range in {
		set[s] = struct{}{}
	}
	return sortedKeys(set)
}

// EnrichBatch implements adapter.SessionAdapter by batch-querying
// `<rootPath>/../conversation_summaries.db` through the pooled read-only reader,
// setting sanitized titles (including 16-hop ancestor titles for subagents),
// subagent flags, parent session IDs, and resolved workspace hints (with
// ephemeral worktree fallback via `projects/<id>.json`).
func (a *Adapter) EnrichBatch(ctx context.Context, rootPath string, batch []adapter.SessionCandidate) {
	if a == nil || a.summaries == nil || len(batch) == 0 {
		return
	}
	ids := make([]string, len(batch))
	for i := range batch {
		ids[i] = batch[i].SessionID
	}
	summaries, err := a.summaries.FetchForBrainRoot(ctx, rootPath, ids)
	if err != nil || len(summaries) == 0 {
		return
	}

	configDir := a.opts.ConfigDirOverride
	if configDir == "" {
		if inferred, ok := ConfigDirFromBrainRoot(rootPath); ok {
			configDir = inferred
		}
	}
	projectCache := make(map[string][]string)

	for i := range batch {
		summary, ok := summaries[batch[i].SessionID]
		if !ok {
			continue
		}
		hasParent := summary.HasParentSession()
		batch[i].HasParentSession = hasParent
		batch[i].IsSubagent = hasParent
		batch[i].ParentSession = summary.ParentConversationID
		if summary.ResolvedTitle != "" {
			if clean := security.SanitizeMetadataTitle(summary.ResolvedTitle); clean != "" {
				batch[i].Title = clean
			}
		}
		if paths := ResolveSummaryWorkspacePathsCached(summary, configDir, projectCache); len(paths) == 1 {
			batch[i].WorkspaceHint = paths[0]
		}
	}
}
