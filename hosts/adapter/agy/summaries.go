package agy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"evertrace/core/security"
	"evertrace/edge/wire"
	hwagy "evertrace/edge/wire/agy"
	"evertrace/hosts/adapter"
	"evertrace/hosts/repo"
	"evertrace/storage/sqlite"

	"github.com/ncruces/go-sqlite3"
)

const (
	DefaultSummaryPoolCapacity = 4
	summaryBusyTimeoutMs       = 100
	summaryBatchSize           = 200
	maxProjectIDBytes          = 128
	maxProjectFileBytes        = 1024 * 1024
	MaxAncestorHops            = 16
)

var worktreeAppDirs = [3]string{"antigravity", "antigravity-cli", "antigravity-ide"}

var (
	ErrSummaryUnsafePath       = errors.New("agy: unsafe conversation_summaries.db path or permissions")
	ErrSummaryInvalidProjectID = errors.New("agy: invalid project_id")
	ErrSummaryInvalidFormat    = errors.New("agy: invalid project json format")
	ErrSummaryDatabase         = errors.New("agy: conversation_summaries.db query failed")
	ErrSummaryIO               = errors.New("agy: summary I/O error")
)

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

func (s ConversationSummary) HasParentSession() bool {
	return s.ParentConversationID != "" || s.NestingDepth > 0
}

type SummaryPool struct {
	pools *sqlite.MultiPool
}

func NewSummaryPool(capacity int) *SummaryPool {
	if capacity <= 0 {
		capacity = DefaultSummaryPoolCapacity
	}
	return &SummaryPool{pools: sqlite.NewMultiPool(capacity, summaryBusyTimeoutMs)}
}

func (p *SummaryPool) Close() error {
	if p == nil || p.pools == nil {
		return nil
	}
	return p.pools.Close()
}

func SummaryDBPathForBrainRoot(brainRoot string) (string, error) {
	norm, ok := wire.NormalizeLexicalAbsolute(brainRoot)
	if !ok {
		return "", ErrSummaryUnsafePath
	}
	appDir := filepath.Dir(norm)
	if appDir == norm || appDir == "" {
		return "", ErrSummaryUnsafePath
	}
	return filepath.Join(appDir, "conversation_summaries.db"), nil
}

// FetchForBrainRoot returns (nil, nil) if conversation_summaries.db is absent, or ErrSummaryUnsafePath on unsafe paths.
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

func (p *SummaryPool) Fetch(
	ctx context.Context,
	dbPath string,
	conversationIDs []string,
) (map[string]ConversationSummary, error) {
	norm, ok := wire.NormalizeLexicalAbsolute(dbPath)
	if !ok {
		return nil, ErrSummaryUnsafePath
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if err := sqlite.CheckRegularPrivateDB(norm); err != nil {
		p.pools.Evict(norm)
		switch {
		case errors.Is(err, os.ErrNotExist):
			return nil, nil
		case errors.Is(err, sqlite.ErrUnsafePath):
			return nil, ErrSummaryUnsafePath
		default:
			return nil, fmt.Errorf("%w: %v", ErrSummaryIO, err)
		}
	}

	var lastErr error
	for attempt := range 2 {
		pool, err := p.pools.Get(norm)
		var out map[string]ConversationSummary
		if err == nil {
			err = pool.WithConn(ctx, func(conn *sqlite3.Conn) error {
				var qErr error
				out, qErr = querySummariesOnConn(conn, conversationIDs)
				return qErr
			})
		}
		if err == nil {
			return out, nil
		}
		if errors.Is(err, os.ErrNotExist) {
			p.pools.Evict(norm)
			return nil, nil
		}
		if errors.Is(err, sqlite.ErrUnsafePath) {
			p.pools.Evict(norm)
			return nil, ErrSummaryUnsafePath
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		lastErr = err
		if attempt == 0 {
			p.pools.Evict(norm)
		}
	}
	return nil, fmt.Errorf("%w: %v", ErrSummaryDatabase, lastErr)
}

func querySummariesOnConn(conn *sqlite3.Conn, conversationIDs []string) (map[string]ConversationSummary, error) {
	cols := adapter.ProbeTableColumns(conn, "conversation_summaries")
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
	cols map[string]bool,
	conversationIDs []string,
) (map[string]ConversationSummary, error) {
	results := make(map[string]ConversationSummary)
	if len(conversationIDs) == 0 {
		return results, nil
	}
	validIDs := make([]string, 0, len(conversationIDs))
	for _, id := range conversationIDs {
		if hwagy.ValidConversationUUID(id) {
			validIDs = append(validIDs, id)
		}
	}
	slices.Sort(validIDs)
	validIDs = slices.Compact(validIDs)

	colOrEmpty := func(name string) string {
		if cols[name] {
			return name
		}
		return "''"
	}
	titleCol, previewCol, agentCol := colOrEmpty("title"), colOrEmpty("preview"), colOrEmpty("agent_name")
	err := adapter.QueryStringIDBatch(conn, validIDs, summaryBatchSize, func(placeholders string) string {
		return fmt.Sprintf(
			"SELECT conversation_id, workspace_uris, project_id, parent_conversation_id, nesting_depth, %s, %s, %s "+
				"FROM conversation_summaries WHERE conversation_id IN (%s)",
			titleCol, previewCol, agentCol, placeholders,
		)
	}, func(stmt *sqlite3.Stmt) {
		convID := stmt.ColumnText(0)
		var depth uint32
		if stmt.ColumnType(4) != sqlite3.NULL {
			if d := stmt.ColumnInt64(4); d > 0 {
				depth = uint32(d)
			}
		}
		results[convID] = ConversationSummary{
			ConversationID:       convID,
			WorkspaceURIs:        parseWorkspaceURIsJSON(colOptText(stmt, 1)),
			ProjectID:            colOptText(stmt, 2),
			ParentConversationID: colOptText(stmt, 3),
			NestingDepth:         depth,
			Title:                colOptText(stmt, 5),
			Preview:              colOptText(stmt, 6),
			AgentName:            colOptText(stmt, 7),
		}
	})
	return results, err
}

func colOptText(stmt *sqlite3.Stmt, col int) string {
	if stmt.ColumnType(col) == sqlite3.NULL {
		return ""
	}
	return stmt.ColumnText(col)
}

func resolveAncestorTitles(conn *sqlite3.Conn, cols map[string]bool, results map[string]ConversationSummary) error {
	all := make(map[string]ConversationSummary, len(results))
	var frontier []string
	for id, item := range results {
		all[id] = item
		if item.ParentConversationID != "" {
			if _, ok := results[item.ParentConversationID]; !ok {
				frontier = append(frontier, item.ParentConversationID)
			}
		}
	}

	for hop := 0; hop < MaxAncestorHops && len(frontier) > 0; hop++ {
		fetched, err := fetchSummariesRaw(conn, cols, frontier)
		if err != nil {
			return err
		}
		frontier = frontier[:0]
		for cid, summary := range fetched {
			all[cid] = summary
			if p := summary.ParentConversationID; p != "" && p != cid {
				if _, seen := all[p]; !seen {
					frontier = append(frontier, p)
				}
			}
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
			node, ok := all[cur]
			if !ok {
				break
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
	var out []string
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		_ = json.Unmarshal([]byte(trimmed), &out)
	}
	return out
}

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

func IsEphemeralWorktreePath(path string) bool {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i := 0; i+2 < len(parts); i++ {
		if parts[i] == ".gemini" && slices.Contains(worktreeAppDirs[:], parts[i+1]) && parts[i+2] == "worktrees" {
			return true
		}
	}
	return false
}

func ResolveProjectFolderURIs(geminiConfigDir, projectID string) ([]string, error) {
	if !ValidProjectID(projectID) {
		return nil, ErrSummaryInvalidProjectID
	}
	cfgNorm, ok := wire.NormalizeLexicalAbsolute(geminiConfigDir)
	if !ok {
		return nil, ErrSummaryUnsafePath
	}
	allowed := []uint32{currentUID()}
	projectsDir := filepath.Join(cfgNorm, "projects")
	for _, dir := range []string{cfgNorm, projectsDir} {
		id, err := adapter.CheckOptionalDir(dir, allowed)
		if err != nil {
			return nil, mapSafeErrToSummaryErr(err)
		}
		if id == nil {
			return nil, nil
		}
	}
	raw, _, exists, err := adapter.ReadOptionalBoundedFile(filepath.Join(projectsDir, projectID+".json"), allowed, maxProjectFileBytes)
	if err != nil {
		return nil, mapSafeErrToSummaryErr(err)
	}
	if !exists {
		return nil, nil
	}
	paths, err := repo.ParseAgyProjectJSON(raw)
	if err != nil {
		return nil, ErrSummaryInvalidFormat
	}
	return paths, nil
}

func mapSafeErrToSummaryErr(err error) error {
	switch {
	case errors.Is(err, adapter.ErrSafeInvalidType), errors.Is(err, adapter.ErrSafeChanged),
		errors.Is(err, adapter.ErrSafeInvalidPerms), errors.Is(err, adapter.ErrSafeOversize):
		return ErrSummaryUnsafePath
	default:
		return ErrSummaryIO
	}
}

func ResolveSummaryWorkspacePathsCached(
	summary ConversationSummary,
	geminiConfigDir string,
	projectCache map[string][]string,
) []string {
	var nonEphemeral, ephemeral []string
	for _, rawURI := range summary.WorkspaceURIs {
		p, ok := repo.DecodeFileURI(rawURI)
		if !ok {
			p, ok = wire.NormalizeLexicalAbsolute(rawURI)
		}
		if !ok {
			continue
		}
		if IsEphemeralWorktreePath(p) {
			ephemeral = append(ephemeral, p)
		} else {
			nonEphemeral = append(nonEphemeral, p)
		}
	}
	if len(nonEphemeral) > 0 {
		return sortUnique(nonEphemeral)
	}

	if geminiConfigDir != "" && summary.ProjectID != "" {
		if projectCache != nil {
			if cached, ok := projectCache[summary.ProjectID]; ok {
				if len(cached) > 0 {
					return slices.Clone(cached)
				}
			} else if fallback, err := ResolveProjectFolderURIs(geminiConfigDir, summary.ProjectID); err == nil {
				deduped := sortUnique(fallback)
				projectCache[summary.ProjectID] = deduped
				if len(deduped) > 0 {
					return slices.Clone(deduped)
				}
			}
		} else if fallback, err := ResolveProjectFolderURIs(geminiConfigDir, summary.ProjectID); err == nil && len(fallback) > 0 {
			return sortUnique(fallback)
		}
	}

	return sortUnique(ephemeral)
}

func sortUnique(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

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
		configDir, _ = ConfigDirFromBrainRoot(rootPath)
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
