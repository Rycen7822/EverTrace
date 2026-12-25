package web

import (
	"context"
	"encoding/json"
	"math"
	"path"
	"strconv"
	"strings"

	"evertrace/internal/codec"
	"evertrace/internal/ipc"
	"evertrace/internal/model"
	"evertrace/internal/store"
)

const (
	contentChunkBytes     = 8192
	sourcePreviewMaxBytes = 65536
	archivePreviewBytes   = 1024
)

var sourceBodyLabels = map[string]string{
	"not_imported":             "未导入",
	"queued":                   "排队中",
	"importing":                "导入中",
	"imported":                 "已导入",
	"blocked_untrusted":        "项目未信任",
	"blocked_unapproved":       "已撤销授权",
	"blocked_scope_unresolved": "未归属项目",
	"partial":                  "部分导入",
	"failed":                   "导入失败",
	"source_replaced":          "原文件已变更",
}

var sourceBodyTones = map[string]string{
	"imported":                 "ok",
	"queued":                   "warn",
	"importing":                "warn",
	"partial":                  "warn",
	"failed":                   "danger",
	"blocked_untrusted":        "danger",
	"blocked_unapproved":       "danger",
	"blocked_scope_unresolved": "danger",
	"source_replaced":          "danger",
}

var sourceHostLabels = map[string]string{
	"codex_rollout_jsonl_v1":  "Codex",
	"codex_session_jsonl":     "Codex",
	"pi_session_jsonl_v1":     "Pi",
	"agy_transcript_jsonl_v1": "AGY",
}

func formatSourceShortTime(us *int64) string {
	if us == nil {
		return ""
	}
	return FormatLocalTimeUS(*us, false)
}

func formatSourceTimeRange(startedUS, endedUS *int64) string {
	if startedUS != nil && endedUS != nil && *endedUS < *startedUS {
		endedUS = nil
	}
	start := formatSourceShortTime(startedUS)
	end := formatSourceShortTime(endedUS)
	if start != "" && end != "" && end != start {
		if len(start) >= 10 && len(end) >= 16 && start[:10] == end[:10] {
			return start + " – " + end[11:]
		}
		return start + " – " + end
	}
	if start != "" {
		return start
	}
	return end
}

func projectNameFromHint(hint string) string {
	cleaned := strings.TrimRight(hint, "/\\")
	if cleaned == "" {
		return ""
	}
	cleaned = strings.ReplaceAll(cleaned, "\\", "/")
	name := path.Base(cleaned)
	if name == "" || name == "." || name == "/" {
		return cleaned
	}
	return name
}

func shortSessionID(sid string) string {
	if len(sid) > 12 {
		return sid[:8]
	}
	return sid
}

// buildSourceCatalogEntryView maps a store.Session to SourceCatalogEntryView with
// exact parity to sources.py:_source_entry.
func buildSourceCatalogEntryView(sess store.Session) SourceCatalogEntryView {
	srcInstID := sess.SourceKey
	if sess.SourceInstanceID != nil && *sess.SourceInstanceID != "" {
		srcInstID = *sess.SourceInstanceID
	}
	title := ""
	if sess.Title != nil {
		title = strings.TrimSpace(*sess.Title)
	}
	wsHint := ""
	if sess.WorkspaceHint != nil {
		wsHint = *sess.WorkspaceHint
	}
	projectName := projectNameFromHint(wsHint)
	bodyState := sess.BodyState
	bodyLabel := sourceBodyLabels[bodyState]
	if bodyLabel == "" {
		bodyLabel = bodyState
	}
	bodyTone := sourceBodyTones[bodyState]
	if bodyTone == "" {
		bodyTone = "muted"
	}
	hostLabel := sourceHostLabels[sess.SourceFormat]
	if hostLabel == "" && sess.Host != nil {
		switch strings.ToLower(*sess.Host) {
		case "codex":
			hostLabel = "Codex"
		case "pi":
			hostLabel = "Pi"
		case "agy", "antigravity":
			hostLabel = "AGY"
		}
	}
	if hostLabel == "" {
		hostLabel = "来源"
	}

	// updated_at_us = max(ended_at_us, file_mtime_us) || started_at_us
	var updatedUS *int64
	if sess.EndedAtUS != nil && sess.FileMtimeUS > 0 {
		v := max(*sess.EndedAtUS, sess.FileMtimeUS)
		updatedUS = &v
	} else if sess.EndedAtUS != nil {
		v := *sess.EndedAtUS
		updatedUS = &v
	} else if sess.FileMtimeUS > 0 {
		v := sess.FileMtimeUS
		updatedUS = &v
	} else if sess.StartedAtUS != nil {
		v := *sess.StartedAtUS
		updatedUS = &v
	}

	sizeLabel := ""
	if sess.FileSize > 0 {
		sizeLabel = HumanBytes(sess.FileSize)
	}

	hasArchive := bodyState == "imported" || bodyState == "partial" || bodyState == "source_replaced"
	progress := "尚未归档"
	if hasArchive {
		if sizeLabel != "" {
			progress = "已归档 " + sizeLabel
		} else {
			progress = "已归档"
		}
	}
	accessDecision := ""
	if sess.AccessDecision != nil {
		accessDecision = *sess.AccessDecision
	}
	canRevoke := accessDecision != "revoked" && (accessDecision != "" ||
		bodyState == "queued" || bodyState == "importing" || bodyState == "imported" ||
		bodyState == "partial" || bodyState == "source_replaced")
	canQueue := bodyState == "not_imported" || bodyState == "failed" || bodyState == "partial" ||
		bodyState == "source_replaced" || bodyState == "blocked_unapproved"

	shortSID := shortSessionID(sess.SessionID)
	rowTitle := firstNonEmpty(title, projectName, shortSID)
	heading := firstNonEmpty(title, projectName, shortSID)

	return SourceCatalogEntryView{
		SourceInstanceID:        srcInstID,
		SourceRevision:          sess.SourceRevision,
		SessionID:               sess.SessionID,
		ShortSessionID:          shortSID,
		Title:                   title,
		ProjectName:             projectName,
		RowTitle:                rowTitle,
		RowTitleTooltip:         firstNonEmpty(title, wsHint, sess.SessionID),
		Heading:                 heading,
		HostLabel:               hostLabel,
		SourceFormat:            sess.SourceFormat,
		IsSubagent:              sess.IsSubagent,
		BodyState:               bodyState,
		BodyLabel:               bodyLabel,
		BodyTone:                bodyTone,
		StartedShort:            formatSourceShortTime(sess.StartedAtUS),
		UpdatedShort:            formatSourceShortTime(updatedUS),
		TimeRangeLabel:          formatSourceTimeRange(sess.StartedAtUS, updatedUS),
		SizeLabel:               sizeLabel,
		FileSize:                sess.FileSize,
		WorkspaceHint:           wsHint,
		WorkspaceResolutionKind: sess.WorkspaceResolutionKind,
		ProgressLabel:           progress,
		HasArchive:              hasArchive,
		CanQueueImport:          canQueue,
		CanRevokeAccess:         canRevoke,
	}
}

type normalizedSourceQuery struct {
	Selection        normalizedScope
	SessionID        *string
	SourceInstanceID *string
	UnassignedOnly   bool
	IncludeSubagents bool
	ImportedOnly     bool
}

func (q normalizedSourceQuery) toMap(selectedID *string) map[string]any {
	return map[string]any{
		"selection":          q.Selection.toMap(),
		"session_id":         q.SessionID,
		"source_instance_id": selectedID,
		"unassigned_only":    q.UnassignedOnly,
		"include_subagents":  q.IncludeSubagents,
		"imported_only":      q.ImportedOnly,
	}
}

func normalizeSourceQueryInput(v any) (normalizedSourceQuery, error) {
	out := normalizedSourceQuery{Selection: normalizedScope{Kind: "all"}}
	if v == nil {
		return out, nil
	}
	m, ok := v.(map[string]any)
	if !ok || !hasOnlyKeys(m,
		"selection", "session_id", "source_instance_id",
		"unassigned_only", "include_subagents", "imported_only",
	) {
		return out, errInvalidInput()
	}
	if rawSel, exists := m["selection"]; exists && rawSel != nil {
		sel, err := normalizeScopeInput(rawSel, false)
		if err != nil {
			return out, err
		}
		out.Selection = sel
	}
	if rawSID, exists := m["session_id"]; exists && rawSID != nil {
		if !validBoundedText(rawSID, 512) {
			return out, errInvalidInput()
		}
		s := rawSID.(string)
		out.SessionID = &s
	}
	if rawInst, exists := m["source_instance_id"]; exists && rawInst != nil {
		if !validBoundedText(rawInst, 1024) {
			return out, errInvalidInput()
		}
		s := rawInst.(string)
		out.SourceInstanceID = &s
	}
	for _, pair := range []struct {
		key string
		dst *bool
	}{
		{"unassigned_only", &out.UnassignedOnly},
		{"include_subagents", &out.IncludeSubagents},
		{"imported_only", &out.ImportedOnly},
	} {
		if raw, exists := m[pair.key]; exists && raw != nil {
			b, ok := raw.(bool)
			if !ok {
				return out, errInvalidInput()
			}
			*pair.dst = b
		}
	}
	return out, nil
}

type sourceCatalogCursorQuery struct {
	Selection        normalizedScope `json:"selection"`
	SessionID        *string         `json:"session_id"`
	SourceInstanceID *string         `json:"source_instance_id"`
	UnassignedOnly   bool            `json:"unassigned_only"`
	IncludeSubagents bool            `json:"include_subagents"`
	ImportedOnly     bool            `json:"imported_only"`
}

func (q normalizedSourceQuery) toCursorQuery() *sourceCatalogCursorQuery {
	return &sourceCatalogCursorQuery{
		Selection:        q.Selection,
		SessionID:        q.SessionID,
		SourceInstanceID: q.SourceInstanceID,
		UnassignedOnly:   q.UnassignedOnly,
		IncludeSubagents: q.IncludeSubagents,
		ImportedOnly:     q.ImportedOnly,
	}
}

func optStringEqual(a, b *string) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (q normalizedSourceQuery) equal(other normalizedSourceQuery) bool {
	return q.Selection == other.Selection &&
		optStringEqual(q.SessionID, other.SessionID) &&
		optStringEqual(q.SourceInstanceID, other.SourceInstanceID) &&
		q.UnassignedOnly == other.UnassignedOnly &&
		q.IncludeSubagents == other.IncludeSubagents &&
		q.ImportedOnly == other.ImportedOnly
}

type sourceCatalogWireCursor struct {
	Algorithm    string                    `json:"algorithm"`
	Query        *sourceCatalogCursorQuery `json:"query"`
	Frontier     uint64                    `json:"frontier"`
	DataIdentity ipc.ReadDataIdentity      `json:"data_identity"`
	Position     string                    `json:"position"`
}

func parseSourceCatalogCursor(raw string, expectedQuery normalizedSourceQuery) (sourceCatalogWireCursor, error) {
	var cur sourceCatalogWireCursor
	if err := codec.UnmarshalStrict([]byte(raw), &cur); err != nil ||
		cur.Algorithm != "scoped_source_metadata_v1" || cur.Query == nil || cur.Position == "" {
		return sourceCatalogWireCursor{}, errInvalidInput()
	}
	var top map[string]any
	if err := json.Unmarshal([]byte(raw), &top); err != nil ||
		!hasExactKeys(top, "algorithm", "query", "frontier", "data_identity", "position") {
		return sourceCatalogWireCursor{}, errInvalidInput()
	}
	qm, ok := top["query"].(map[string]any)
	if !ok || !hasExactKeys(qm,
		"selection", "session_id", "source_instance_id",
		"unassigned_only", "include_subagents", "imported_only",
	) {
		return sourceCatalogWireCursor{}, errInvalidInput()
	}
	if _, ok := qm["selection"].(map[string]any); !ok {
		return sourceCatalogWireCursor{}, errInvalidInput()
	}
	if _, ok := qm["unassigned_only"].(bool); !ok {
		return sourceCatalogWireCursor{}, errInvalidInput()
	}
	if _, ok := qm["include_subagents"].(bool); !ok {
		return sourceCatalogWireCursor{}, errInvalidInput()
	}
	if _, ok := qm["imported_only"].(bool); !ok {
		return sourceCatalogWireCursor{}, errInvalidInput()
	}
	curQuery, err := normalizeSourceQueryInput(qm)
	if err != nil || !curQuery.equal(expectedQuery) {
		return sourceCatalogWireCursor{}, errInvalidInput()
	}
	return cur, nil
}

func (s *Server) handleReadSourceCatalog(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "query", "after", "expected_frontier", "limit") {
		return nil, errInvalidInput()
	}
	expectedFrontier, err := parseFrontier(payload["expected_frontier"], true, false)
	if err != nil {
		return nil, err
	}
	afterRaw := payload["after"]
	if !validRef(afterRaw, true) {
		return nil, parseErrInvalidRead()
	}
	limit := 32
	if rawLim, exists := payload["limit"]; exists && rawLim != nil {
		n, err := parseExactInt(rawLim)
		if err != nil || n < 1 || n > 64 {
			return nil, errInvalidInput()
		}
		limit = int(n)
	}
	q, err := normalizeSourceQueryInput(payload["query"])
	if err != nil {
		return nil, err
	}
	selectedID := q.SourceInstanceID

	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}

	afterPos := ""
	if afterStr, ok := afterRaw.(string); ok {
		cur, cErr := parseSourceCatalogCursor(afterStr, q)
		if cErr != nil {
			return nil, cErr
		}
		if expectedFrontier != nil && cur.Frontier != *expectedFrontier {
			return nil, errInvalidInput()
		}
		if cur.DataIdentity != state.DataIdentity || cur.Frontier > state.Frontier {
			return map[string]any{"conflict": true}, nil
		}
		afterPos = cur.Position
	}
	if expectedFrontier != nil && state.Frontier < *expectedFrontier {
		return map[string]any{"conflict": true}, nil
	}

	var (
		frontier       uint64
		catalogState   = "ready"
		entries        []SourceCatalogEntryView
		groups         []SourceCatalogGroupView
		selectedEntry  *SourceCatalogEntryView
		timelineDetail *SourceCatalogDetailData
		nextCursor     any
		totalCount     int64
	)

	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))

		// Gate explicit scope selections before querying catalog or exact source detail.
		switch q.Selection.Kind {
		case "repository":
			purged, pErr := rx.IsRepositoryPurged(q.Selection.RepositoryID)
			if pErr != nil {
				return pErr
			}
			if purged {
				catalogState = "missing"
				return nil
			}
			ok, aErr := isRepositoryReadableTx(rx, q.Selection.RepositoryID)
			if aErr != nil {
				return aErr
			}
			if !ok {
				catalogState = "access_denied"
				return nil
			}
		case "worktree":
			ok, aErr := isScopeReadableTx(rx, "", q.Selection.WorktreeID)
			if aErr != nil {
				return aErr
			}
			if !ok {
				catalogState = "access_denied"
				return nil
			}
		case "task":
			tStmt, _, tErr := rx.Conn().Prepare(`
				SELECT EXISTS (SELECT 1 FROM tasks WHERE task_id = ? AND is_current = 1)
			`)
			if tErr != nil {
				return tErr
			}
			tStmt.BindText(1, q.Selection.TaskID)
			var taskExists int64
			if tStmt.Step() {
				taskExists = tStmt.ColumnInt64(0)
			}
			stepErr := tStmt.Err()
			tStmt.Close()
			if stepErr != nil {
				return stepErr
			}
			if taskExists == 0 {
				catalogState = "missing"
				return nil
			}
			ok, aErr := isTaskReadableTx(rx, q.Selection.TaskID)
			if aErr != nil {
				return aErr
			}
			if !ok {
				catalogState = "access_denied"
				return nil
			}
		case "global":
			return nil
		}

		sq := store.SourceCatalogQuery{
			Limit:            limit,
			AfterCursor:      afterPos,
			IncludeSubagents: q.IncludeSubagents,
			ImportedOnly:     q.ImportedOnly,
			UnassignedOnly:   q.UnassignedOnly || q.Selection.Kind == "unassigned",
			RepositoryID:     q.Selection.RepositoryID,
			WorktreeID:       q.Selection.WorktreeID,
			TaskID:           q.Selection.TaskID,
		}
		if q.SessionID != nil {
			if len(*q.SessionID) >= 4 {
				sq.SessionIDPrefix = *q.SessionID
			} else {
				sq.SessionID = *q.SessionID
			}
		}
		page, err := rx.ListSourceCatalog(sq)
		if err != nil {
			return err
		}
		totalCount = page.TotalCount

		groupIndex := make(map[string]int)
		for _, sess := range page.Items {
			entry := buildSourceCatalogEntryView(sess)
			entries = append(entries, entry)
			if idx, exists := groupIndex[entry.SessionID]; exists {
				groups[idx].Entries = append(groups[idx].Entries, entry)
			} else {
				groupIndex[entry.SessionID] = len(groups)
				groups = append(groups, SourceCatalogGroupView{
					SessionID: entry.SessionID,
					Entries:   []SourceCatalogEntryView{entry},
				})
			}
			if selectedID != nil && entry.SourceInstanceID == *selectedID {
				cp := entry
				selectedEntry = &cp
			}
		}

		// Exact lookup if selected source_instance_id wasn't on current filtered page;
		// preserve active selection/session filters so exact lookup cannot bypass scope gating.
		if selectedID != nil && selectedEntry == nil {
			exactQ := sq
			exactQ.SourceInstanceID = *selectedID
			exactQ.IncludeSubagents = true
			exactQ.ImportedOnly = false
			exactQ.AfterCursor = ""
			exactQ.Limit = 1
			exactPage, err := rx.ListSourceCatalog(exactQ)
			if err == nil && len(exactPage.Items) == 1 {
				e := buildSourceCatalogEntryView(exactPage.Items[0])
				selectedEntry = &e
			}
		}

		if page.HasMore && page.NextCursor != "" {
			if b, mErr := json.Marshal(sourceCatalogWireCursor{
				Algorithm:    "scoped_source_metadata_v1",
				Query:        q.toCursorQuery(),
				Frontier:     frontier,
				DataIdentity: state.DataIdentity,
				Position:     page.NextCursor,
			}); mErr == nil {
				nextCursor = string(b)
			}
		}

		if selectedEntry != nil {
			sessOK, aErr := isSessionReadableTx(rx, selectedEntry.SessionID, selectedEntry.SourceInstanceID)
			if aErr != nil {
				return aErr
			}
			if !sessOK {
				detailVM := SourceCatalogDetailData{
					Item:         selectedEntry,
					ShowTimeline: true,
					Timeline: &SessionTimelineMetaView{
						State:    "access_denied",
						Frontier: strconv.FormatUint(frontier, 10),
					},
					EpisodesItems: SessionEpisodesItemsData{State: "access_denied"},
					PageLimit:     12,
					TotalPages:    1,
					Descending:    true,
				}
				timelineDetail = &detailVM
				return nil
			}
			epPage, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{
				SessionID:        selectedEntry.SessionID,
				SourceInstanceID: selectedEntry.SourceInstanceID,
				Descending:       true,
				Limit:            12,
			})
			if err != nil {
				return err
			}
			epTotal := countSessionEpisodesTotal(rx, selectedEntry.SessionID)
			detailVM := buildSourceCatalogDetailData(selectedEntry, epPage, epTotal, frontier, state.DataIdentity, 12, true)
			timelineDetail = &detailVM
		}
		return nil
	}); err != nil {
		return nil, err
	}

	listHTML, err := s.renderTemplate("source_catalog.html", SourceCatalogData{
		State:  catalogState,
		Groups: groups,
	})
	if err != nil {
		return nil, err
	}
	detailVM := SourceCatalogDetailData{PageLimit: 12, Descending: true}
	if timelineDetail != nil {
		detailVM = *timelineDetail
	}
	detailHTML, err := s.renderTemplate("source_catalog_detail.html", detailVM)
	if err != nil {
		return nil, err
	}

	var selectedOut *string
	if selectedEntry != nil {
		v := selectedEntry.SourceInstanceID
		selectedOut = &v
	}
	var matchingOut any
	accuracy := "unknown"
	if catalogState == "ready" {
		matchingOut = strconv.FormatInt(totalCount, 10)
		accuracy = "exact"
	}
	return map[string]any{
		"html":           listHTML,
		"detail_html":    detailHTML,
		"query":          q.toMap(selectedOut),
		"frontier":       strconv.FormatUint(frontier, 10),
		"next_cursor":    nextCursor,
		"count":          len(entries),
		"state":          catalogState,
		"matching_count": matchingOut,
		"count_basis": map[string]any{
			"unit":      "source_instance",
			"time_kind": "current",
			"accuracy":  accuracy,
		},
	}, nil
}

// --- Session Episodes Timeline ---

type sessionEpisodeWireCursor struct {
	Algorithm        string               `json:"algorithm"`
	SessionID        string               `json:"session_id"`
	SourceInstanceID *string              `json:"source_instance_id"`
	Frontier         uint64               `json:"frontier"`
	DataIdentity     ipc.ReadDataIdentity `json:"data_identity"`
	Position         string               `json:"position"`
	Descending       bool                 `json:"descending"`
}

func encodeSessionEpisodePosition(cur *store.SessionEpisodeCursor) string {
	if cur == nil {
		return ""
	}
	return "ep:" + strconv.FormatInt(cur.SourceWatermark, 10) + ":" + cur.EpisodeID
}

func decodeSessionEpisodePosition(pos string) (*store.SessionEpisodeCursor, bool) {
	rest, ok := strings.CutPrefix(pos, "ep:")
	if !ok {
		return nil, false
	}
	wmStr, epID, ok := strings.Cut(rest, ":")
	if !ok || wmStr == "" || epID == "" {
		return nil, false
	}
	wm, err := strconv.ParseInt(wmStr, 10, 64)
	if err != nil {
		return nil, false
	}
	return &store.SessionEpisodeCursor{SourceWatermark: wm, EpisodeID: epID}, true
}

func buildEpisodeDigestCardView(d store.SemanticDigest, legacy bool) EpisodeDigestCardView {
	var dm model.SemanticDigest
	_ = codec.UnmarshalStrict([]byte(d.PayloadJSON), &dm)

	app := dm.Application
	var counts []string
	countSpecs := []struct {
		lbl string
		n   int
	}{
		{"决定", len(app.DecisionDelta)},
		{"未走通", len(app.FailedRoutes)},
		{"结果", len(app.OutcomeDelta)},
		{"未解决", len(app.OpenLoops)},
		{"已解决", len(app.ResolvedItems)},
		{"进展", len(app.ProgressDelta)},
		{"略过", len(app.Omissions)},
	}
	for _, cs := range countSpecs {
		if cs.n > 0 {
			counts = append(counts, cs.lbl+" "+strconv.Itoa(cs.n))
		}
	}

	preview := ""
	if app.KeyInsight != nil && strings.TrimSpace(*app.KeyInsight) != "" {
		preview = strings.TrimSpace(*app.KeyInsight)
	} else {
		for _, grp := range [][]model.SemanticStructuredDelta{
			app.DecisionDelta, app.OutcomeDelta, app.FailedRoutes,
			app.OpenLoops, app.ResolvedItems, app.ProgressDelta,
		} {
			for _, entry := range grp {
				if v := strings.TrimSpace(entry.Value); v != "" {
					preview = v
					break
				}
			}
			if preview != "" {
				break
			}
		}
	}

	var scorePtr *int
	if app.OutcomeScore != nil {
		v := int(*app.OutcomeScore)
		scorePtr = &v
	}
	created := d.CreatedAtUS
	return EpisodeDigestCardView{
		Legacy:           legacy,
		SemanticDigestID: d.SemanticDigestID,
		Status:           d.Status,
		OutcomeScore:     scorePtr,
		CreatedAtUS:      &created,
		Counts:           counts,
		PreviewText:      preview,
	}
}

func buildSessionEpisodesItems(page *store.SessionEpisodesPage, startIndex int, descending bool) SessionEpisodesItemsData {
	out := SessionEpisodesItemsData{State: "ready"}
	for i, card := range page.Items {
		var ep model.WorkEpisode
		_ = codec.UnmarshalStrict([]byte(card.Episode.PayloadJSON), &ep)
		digests := make([]EpisodeDigestCardView, 0, len(card.Digests))
		primaryDigestID := ""
		for _, d := range card.Digests {
			dv := buildEpisodeDigestCardView(d, false)
			if primaryDigestID == "" {
				primaryDigestID = dv.SemanticDigestID
			}
			digests = append(digests, dv)
		}
		epNum := startIndex + i
		if descending {
			epNum = max(1, startIndex-i)
		}
		out.Episodes = append(out.Episodes, EpisodeCardView{
			EpisodeID:         card.Episode.EpisodeID,
			EpisodeRevisionID: card.Episode.RevisionID,
			PrimaryDigestID:   primaryDigestID,
			EpNum:             epNum,
			PhaseKind:         string(ep.PhaseContract.PhaseKind),
			PhaseLabel:        ep.PhaseContract.PhaseLabel,
			TimeRange:         FormatEpisodeTimeRange(card.Episode.StartedAtUS, card.Episode.EndedAtUS),
			LifecycleStatus:   card.Episode.LifecycleStatus,
			BoundaryStatus:    card.Episode.BoundaryStatus,
			ObservationCount:  len(ep.SourceObservationRefs),
			LocalGoal:         ep.PhaseContract.LocalGoal,
			Digests:           digests,
		})
	}
	for _, ld := range page.LegacyDigests {
		out.LegacyDigests = append(out.LegacyDigests, buildEpisodeDigestCardView(ld, true))
	}
	return out
}

func countSessionEpisodesTotal(rx *store.ReadTx, sessionID string) int {
	n, err := rx.CountSessionEpisodes(sessionID)
	if err != nil {
		return 0
	}
	return int(n)
}

func buildSourceCatalogDetailData(
	item *SourceCatalogEntryView,
	page *store.SessionEpisodesPage,
	totalEpisodeCount int,
	frontier uint64,
	identity ipc.ReadDataIdentity,
	pageLimit int,
	descending bool,
) SourceCatalogDetailData {
	totalItems := totalEpisodeCount
	if totalItems < len(page.Items) {
		totalItems = len(page.Items)
	}
	if totalItems == 0 {
		totalItems = len(page.LegacyDigests)
	}
	startIdx := 1
	if descending && totalItems > 0 {
		startIdx = totalItems
	}
	itemsVM := buildSessionEpisodesItems(page, startIdx, descending)

	nextCurStr := ""
	if page.HasMore && page.NextCursor != nil {
		srcID := item.SourceInstanceID
		wire := sessionEpisodeWireCursor{
			Algorithm:        "session_episodes_v1",
			SessionID:        item.SessionID,
			SourceInstanceID: &srcID,
			Frontier:         frontier,
			DataIdentity:     identity,
			Position:         encodeSessionEpisodePosition(page.NextCursor),
			Descending:       descending,
		}
		if b, err := json.Marshal(wire); err == nil {
			nextCurStr = string(b)
		}
	}
	totalPages := 1
	if pageLimit > 0 && totalItems > pageLimit {
		totalPages = int(math.Ceil(float64(totalItems) / float64(pageLimit)))
	}
	if page.HasMore && totalPages == 1 {
		totalPages = 2
	}
	showTimeline := item.HasArchive || len(page.Items) > 0 || len(page.LegacyDigests) > 0 || page.PendingUncutCount > 0
	return SourceCatalogDetailData{
		Item:         item,
		ShowTimeline: showTimeline,
		Timeline: &SessionTimelineMetaView{
			State:             "ready",
			Frontier:          strconv.FormatUint(frontier, 10),
			NextCursor:        nextCurStr,
			PendingUncutCount: int(page.PendingUncutCount),
			Episodes:          len(itemsVM.Episodes) > 0,
			LegacyDigests:     len(itemsVM.LegacyDigests) > 0,
		},
		EpisodesItems: itemsVM,
		PageLimit:     pageLimit,
		TotalItems:    totalItems,
		InitialCount:  len(itemsVM.Episodes),
		TotalPages:    totalPages,
		BadgeCount:    totalItems,
		ShowPager:     totalItems > pageLimit || nextCurStr != "",
		Descending:    descending,
	}
}

func (s *Server) handleReadSessionEpisodes(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload,
		"kind", "session_id", "source_instance_id", "after", "expected_frontier",
		"limit", "start_index", "descending",
	) {
		return nil, errInvalidInput()
	}
	expectedFrontier, err := parseFrontier(payload["expected_frontier"], true, false)
	if err != nil {
		return nil, err
	}
	sessionID, ok := payload["session_id"].(string)
	if !ok || !validBoundedText(sessionID, 512) {
		return nil, parseErrInvalidRead()
	}
	var sourceInstanceID *string
	if rawInst, exists := payload["source_instance_id"]; exists && rawInst != nil {
		if !validBoundedText(rawInst, 1024) {
			return nil, parseErrInvalidRead()
		}
		s := rawInst.(string)
		sourceInstanceID = &s
	}
	afterRaw := payload["after"]
	if !validRef(afterRaw, true) {
		return nil, parseErrInvalidRead()
	}
	limit := 12
	if rawLim, exists := payload["limit"]; exists && rawLim != nil {
		n, err := parseExactInt(rawLim)
		if err != nil || n < 1 || n > 32 {
			return nil, parseErrInvalidRead()
		}
		limit = int(n)
	}
	startIndex := 1
	if rawStart, exists := payload["start_index"]; exists && rawStart != nil {
		n, err := parseExactInt(rawStart)
		if err != nil || n < 1 || n > 1_000_000 {
			return nil, parseErrInvalidRead()
		}
		startIndex = int(n)
	}
	descending := true
	if rawDesc, exists := payload["descending"]; exists && rawDesc != nil {
		b, ok := rawDesc.(bool)
		if !ok {
			return nil, parseErrInvalidRead()
		}
		descending = b
	}

	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}

	var afterCursor *store.SessionEpisodeCursor
	if afterStr, ok := afterRaw.(string); ok {
		var cur sessionEpisodeWireCursor
		if err := codec.UnmarshalStrict([]byte(afterStr), &cur); err != nil ||
			cur.Algorithm != "session_episodes_v1" ||
			cur.SessionID != sessionID ||
			cur.Descending != descending ||
			(cur.SourceInstanceID == nil) != (sourceInstanceID == nil) ||
			(cur.SourceInstanceID != nil && *cur.SourceInstanceID != *sourceInstanceID) {
			return nil, errInvalidInput()
		}
		if expectedFrontier != nil && cur.Frontier != *expectedFrontier {
			return nil, errInvalidInput()
		}
		pos, ok := decodeSessionEpisodePosition(cur.Position)
		if !ok {
			return nil, errInvalidInput()
		}
		if cur.DataIdentity != state.DataIdentity || cur.Frontier > state.Frontier {
			return map[string]any{"conflict": true}, nil
		}
		afterCursor = pos
	}
	if expectedFrontier != nil && state.Frontier < *expectedFrontier {
		return map[string]any{"conflict": true}, nil
	}

	var (
		frontier     uint64
		epPage       *store.SessionEpisodesPage
		totalCount   int
		accessDenied bool
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		if expectedFrontier != nil && frontier < *expectedFrontier {
			return store.ErrConflict
		}
		srcInst := ""
		if sourceInstanceID != nil {
			srcInst = *sourceInstanceID
		}
		allowed, aErr := isSessionReadableTx(rx, sessionID, srcInst)
		if aErr != nil {
			return aErr
		}
		if !allowed {
			accessDenied = true
			return nil
		}
		epPage, err = rx.ListSessionEpisodes(store.SessionEpisodesQuery{
			SessionID:        sessionID,
			SourceInstanceID: srcInst,
			Descending:       descending,
			After:            afterCursor,
			Limit:            limit,
		})
		if err != nil {
			return err
		}
		totalCount = countSessionEpisodesTotal(rx, sessionID)
		return nil
	}); err != nil {
		if err == store.ErrConflict {
			return map[string]any{"conflict": true}, nil
		}
		return nil, err
	}

	if accessDenied {
		htmlStr, err := s.renderTemplate("session_episodes_items.html", SessionEpisodesItemsData{
			State: "access_denied",
		})
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"html":                htmlStr,
			"state":               "access_denied",
			"frontier":            strconv.FormatUint(frontier, 10),
			"next_cursor":         nil,
			"count":               0,
			"matching_count":      nil,
			"pending_uncut_count": int64(0),
		}, nil
	}

	itemsVM := buildSessionEpisodesItems(epPage, startIndex, descending)
	htmlStr, err := s.renderTemplate("session_episodes_items.html", itemsVM)
	if err != nil {
		return nil, err
	}

	var nextCursor any
	if epPage.HasMore && epPage.NextCursor != nil {
		wire := sessionEpisodeWireCursor{
			Algorithm:        "session_episodes_v1",
			SessionID:        sessionID,
			SourceInstanceID: sourceInstanceID,
			Frontier:         frontier,
			DataIdentity:     state.DataIdentity,
			Position:         encodeSessionEpisodePosition(epPage.NextCursor),
			Descending:       descending,
		}
		if b, mErr := json.Marshal(wire); mErr == nil {
			nextCursor = string(b)
		}
	}
	itemCount := len(itemsVM.Episodes)
	if itemCount == 0 {
		itemCount = len(itemsVM.LegacyDigests)
	}
	if totalCount == 0 {
		totalCount = len(itemsVM.LegacyDigests)
	}
	if totalCount < itemCount {
		totalCount = itemCount
	}
	return map[string]any{
		"html":                htmlStr,
		"state":               "ready",
		"frontier":            strconv.FormatUint(frontier, 10),
		"next_cursor":         nextCursor,
		"count":               itemCount,
		"matching_count":      strconv.Itoa(totalCount),
		"pending_uncut_count": epPage.PendingUncutCount,
	}, nil
}

// --- Source Archive (Revisions & Records + 1 KiB Truncated Previews) ---

func (s *Server) readSourceRecordText(ctx context.Context, rec store.SourceRecord, maxBytes uint64) string {
	if rec.SurfaceText != nil && *rec.SurfaceText != "" {
		raw := []byte(*rec.SurfaceText)
		if uint64(len(raw)) > maxBytes {
			sliced, _, _ := UTF8Slice(raw, 0, int(maxBytes))
			return string(sliced)
		}
		return *rec.SurfaceText
	}
	if s.casReader != nil {
		if data, err := s.casReader.ReadProtectedSource(ctx, rec, maxBytes); err == nil && len(data) > 0 {
			if uint64(len(data)) > maxBytes {
				sliced, _, _ := UTF8Slice(data, 0, int(maxBytes))
				return string(sliced)
			}
			return string(data)
		}
	}
	return ""
}

type sourceArchiveWireCursor struct {
	Algorithm        string               `json:"algorithm"`
	QueryKind        string               `json:"query_kind"`
	SourceInstanceID string               `json:"source_instance_id"`
	SourceRevision   string               `json:"source_revision,omitempty"`
	FromSequence     *int64               `json:"from_sequence,omitempty"`
	UntilSequence    *int64               `json:"until_sequence,omitempty"`
	Frontier         uint64               `json:"frontier"`
	DataIdentity     ipc.ReadDataIdentity `json:"data_identity"`
	Position         json.RawMessage      `json:"position"`
}

type sourceArchiveRevisionCursorPos struct {
	IsCurrent      bool   `json:"is_current"`
	AdmissionSeq   int64  `json:"admission_seq"`
	SourceSequence int64  `json:"source_sequence"`
	SourceRevision string `json:"source_revision"`
}

type sourceArchiveRecordCursorPos struct {
	SourceSequence  int64  `json:"source_sequence"`
	SourceReceiptID string `json:"source_receipt_id"`
}

func equalInt64Ptr(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func calcTotalPages(totalCount int64, limit int, hasMore bool) int {
	totalPages := 1
	if limit > 0 && totalCount > int64(limit) {
		totalPages = int((totalCount + int64(limit) - 1) / int64(limit))
	}
	if hasMore && totalPages == 1 {
		totalPages = 2
	}
	return totalPages
}

func (s *Server) handleReadSourceArchive(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "query", "after", "expected_frontier", "limit") {
		return nil, errInvalidInput()
	}
	expectedFrontier, err := parseFrontier(payload["expected_frontier"], true, false)
	if err != nil {
		return nil, err
	}
	afterRaw := payload["after"]
	if !validRef(afterRaw, true) {
		return nil, parseErrInvalidRead()
	}
	limit := 32
	if rawLim, exists := payload["limit"]; exists && rawLim != nil {
		n, err := parseExactInt(rawLim)
		if err != nil || n < 1 || n > 32 {
			return nil, errInvalidInput()
		}
		limit = int(n)
	}
	qm, ok := payload["query"].(map[string]any)
	if !ok {
		return nil, errInvalidInput()
	}
	qKind, ok := qm["kind"].(string)
	if !ok || (qKind != "revisions" && qKind != "records") {
		return nil, errInvalidInput()
	}
	srcInstID, ok := qm["source_instance_id"].(string)
	if !ok || !validBoundedText(srcInstID, 1024) {
		return nil, errInvalidInput()
	}

	var srcRev string
	var fromSeq, untilSeq *int64
	if qKind == "revisions" {
		if !hasOnlyKeys(qm, "kind", "source_instance_id") {
			return nil, errInvalidInput()
		}
	} else {
		if !hasOnlyKeys(qm, "kind", "source_instance_id", "source_revision", "from_sequence", "until_sequence") {
			return nil, errInvalidInput()
		}
		if !validHex64(qm["source_revision"]) {
			return nil, errInvalidInput()
		}
		srcRev = qm["source_revision"].(string)
		if rawFrom, exists := qm["from_sequence"]; exists && rawFrom != nil {
			u, err := parseFrontier(rawFrom, false, false)
			if err != nil {
				return nil, err
			}
			v := int64(*u)
			fromSeq = &v
		}
		if rawUntil, exists := qm["until_sequence"]; exists && rawUntil != nil {
			u, err := parseFrontier(rawUntil, false, false)
			if err != nil {
				return nil, err
			}
			v := int64(*u)
			untilSeq = &v
		}
		if fromSeq != nil && untilSeq != nil && *fromSeq >= *untilSeq {
			return nil, errInvalidInput()
		}
	}

	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}

	var revAfter *store.SourceArchiveRevisionCursor
	var recAfter *store.SourceArchiveRecordCursor
	if afterStr, ok := afterRaw.(string); ok {
		var cur sourceArchiveWireCursor
		if err := codec.UnmarshalStrict([]byte(afterStr), &cur); err != nil ||
			cur.Algorithm != "source_archive_metadata_v1" ||
			cur.QueryKind != qKind ||
			cur.SourceInstanceID != srcInstID ||
			len(cur.Position) == 0 {
			return nil, errInvalidInput()
		}
		if expectedFrontier != nil && cur.Frontier != *expectedFrontier {
			return nil, errInvalidInput()
		}
		if qKind == "revisions" {
			if cur.SourceRevision != "" || cur.FromSequence != nil || cur.UntilSequence != nil {
				return nil, errInvalidInput()
			}
			var pos sourceArchiveRevisionCursorPos
			if err := codec.UnmarshalStrict(cur.Position, &pos); err != nil || pos.SourceRevision == "" {
				return nil, errInvalidInput()
			}
			if cur.DataIdentity != state.DataIdentity || cur.Frontier > state.Frontier {
				return map[string]any{"conflict": true}, nil
			}
			revAfter = &store.SourceArchiveRevisionCursor{
				IsCurrent:      pos.IsCurrent,
				AdmissionSeq:   pos.AdmissionSeq,
				SourceSequence: pos.SourceSequence,
				SourceRevision: pos.SourceRevision,
			}
		} else {
			if cur.SourceRevision != srcRev ||
				!equalInt64Ptr(cur.FromSequence, fromSeq) ||
				!equalInt64Ptr(cur.UntilSequence, untilSeq) {
				return nil, errInvalidInput()
			}
			var pos sourceArchiveRecordCursorPos
			if err := codec.UnmarshalStrict(cur.Position, &pos); err != nil || pos.SourceReceiptID == "" {
				return nil, errInvalidInput()
			}
			if cur.DataIdentity != state.DataIdentity || cur.Frontier > state.Frontier {
				return map[string]any{"conflict": true}, nil
			}
			recAfter = &store.SourceArchiveRecordCursor{
				SourceSequence:  pos.SourceSequence,
				SourceReceiptID: pos.SourceReceiptID,
			}
		}
	}
	if expectedFrontier != nil && state.Frontier < *expectedFrontier {
		return map[string]any{"conflict": true}, nil
	}

	var (
		frontier uint64
		vm       SourceArchiveData
		nextCur  any
		matchCnt int64
	)
	vm.State = "ready"
	vm.QueryKind = qKind
	vm.SourceInstanceID = srcInstID
	if fromSeq != nil {
		vm.FromSequence = strconv.FormatInt(*fromSeq, 10)
	}
	if untilSeq != nil {
		vm.UntilSequence = strconv.FormatInt(*untilSeq, 10)
	}

	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		allowed, aErr := isSourceInstanceReadableTx(rx, srcInstID)
		if aErr != nil {
			return aErr
		}
		if !allowed {
			vm.State = "access_denied"
			vm.TotalPages = 1
			return nil
		}
		if qKind == "revisions" {
			totalRevs, err := rx.CountSourceArchiveRevisions(srcInstID)
			if err != nil {
				return err
			}
			revs, hasMore, err := rx.ListSourceArchiveRevisions(srcInstID, "", revAfter, limit)
			if err != nil {
				return err
			}
			for _, rv := range revs {
				vm.Revisions = append(vm.Revisions, rv.Watermark.SourceRevision)
			}
			matchCnt = totalRevs
			vm.MatchingCount = &matchCnt
			vm.TotalPages = calcTotalPages(matchCnt, limit, hasMore)
			if hasMore && len(revs) > 0 {
				last := revs[len(revs)-1]
				if posRaw, mErr := json.Marshal(sourceArchiveRevisionCursorPos{
					IsCurrent:      last.IsCurrent,
					AdmissionSeq:   last.Watermark.AdmissionSeq,
					SourceSequence: last.Watermark.SourceSequence,
					SourceRevision: last.Watermark.SourceRevision,
				}); mErr == nil {
					if b, mErr := json.Marshal(sourceArchiveWireCursor{
						Algorithm:        "source_archive_metadata_v1",
						QueryKind:        "revisions",
						SourceInstanceID: srcInstID,
						Frontier:         frontier,
						DataIdentity:     state.DataIdentity,
						Position:         posRaw,
					}); mErr == nil {
						s := string(b)
						nextCur = s
						vm.NextCursor = s
					}
				}
			}
			return nil
		}

		recQuery := store.SourceArchiveRecordsQuery{
			SourceInstanceID: srcInstID,
			SourceRevision:   srcRev,
			FromSequence:     fromSeq,
			UntilSequence:    untilSeq,
			After:            recAfter,
			Limit:            limit,
		}
		totalRecs, err := rx.CountSourceArchiveRecords(recQuery)
		if err != nil {
			return err
		}
		recs, hasMore, err := rx.ListSourceArchiveRecords(recQuery)
		if err != nil {
			return err
		}
		suppSet := make(map[string]struct{})
		if supps, err := rx.ListSuppressionHashes(); err == nil {
			for _, sh := range supps {
				suppSet[sh.RefHash] = struct{}{}
			}
		}
		for _, rec := range recs {
			recOK, aErr := isSourceRecordReadableTx(rx, &rec)
			if aErr != nil {
				return aErr
			}
			if !recOK {
				continue
			}
			text := s.readSourceRecordText(ctx, rec, archivePreviewBytes)
			suppressed := rec.SuppressionRefHash != nil
			if suppressed {
				_, suppressed = suppSet[*rec.SuppressionRefHash]
			}
			pres := "non_text"
			var parsed *JSONLTurnView
			if text != "" {
				pres = "inline"
				if rec.ProtectedLength > archivePreviewBytes {
					pres = "preview"
				}
				p := ParseHumanJSONL(text, false)
				parsed = &p
				if p.IsMeta {
					vm.MetaCount++
				}
			}
			dispTS := rec.EventTimeUS
			if dispTS == 0 {
				dispTS = rec.RecordedAtUS
			}
			var dispPtr *int64
			if dispTS > 0 {
				t := dispTS
				dispPtr = &t
			}
			vm.Rows = append(vm.Rows, ArchiveRecordRowView{
				StableKey:                  rec.SourceObservationID,
				ObservationID:              rec.SourceObservationID,
				Sequence:                   uint64(max(rec.SourceSequence, 0)),
				SourceRole:                 sourceRoleFromRecord(rec),
				DisplayTimeUS:              dispPtr,
				DefaultRetrievalSuppressed: suppressed,
				Presentation:               pres,
				PreviewTruncated:           rec.ProtectedLength > int64(len(text)),
				Parsed:                     parsed,
			})
		}
		matchCnt = totalRecs
		vm.MatchingCount = &matchCnt
		vm.TotalPages = calcTotalPages(matchCnt, limit, hasMore)
		if hasMore && len(recs) > 0 {
			last := recs[len(recs)-1]
			if posRaw, mErr := json.Marshal(sourceArchiveRecordCursorPos{
				SourceSequence:  last.SourceSequence,
				SourceReceiptID: last.SourceReceiptID,
			}); mErr == nil {
				if b, mErr := json.Marshal(sourceArchiveWireCursor{
					Algorithm:        "source_archive_metadata_v1",
					QueryKind:        "records",
					SourceInstanceID: srcInstID,
					SourceRevision:   srcRev,
					FromSequence:     fromSeq,
					UntilSequence:    untilSeq,
					Frontier:         frontier,
					DataIdentity:     state.DataIdentity,
					Position:         posRaw,
				}); mErr == nil {
					s := string(b)
					nextCur = s
					vm.NextCursor = s
				}
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}

	htmlStr, err := s.renderTemplate("source_archive.html", vm)
	if err != nil {
		return nil, err
	}
	queryOut := map[string]any{"kind": qKind, "source_instance_id": srcInstID}
	if qKind == "records" {
		queryOut["source_revision"] = srcRev
		if fromSeq != nil {
			queryOut["from_sequence"] = strconv.FormatInt(*fromSeq, 10)
		} else {
			queryOut["from_sequence"] = nil
		}
		if untilSeq != nil {
			queryOut["until_sequence"] = strconv.FormatInt(*untilSeq, 10)
		} else {
			queryOut["until_sequence"] = nil
		}
	}
	countUnit := "retained_source_record"
	if qKind == "revisions" {
		countUnit = "archive_revision"
	}
	var matchOut any
	accuracy := "unknown"
	if vm.State == "ready" {
		matchOut = strconv.FormatInt(matchCnt, 10)
		accuracy = "exact"
	}
	return map[string]any{
		"html":           htmlStr,
		"query":          queryOut,
		"frontier":       strconv.FormatUint(frontier, 10),
		"next_cursor":    nextCur,
		"state":          vm.State,
		"matching_count": matchOut,
		"count_basis": map[string]any{
			"unit":      countUnit,
			"time_kind": "current",
			"accuracy":  accuracy,
		},
	}, nil
}

func sourceRoleFromRecord(rec store.SourceRecord) string {
	var m map[string]any
	if err := json.Unmarshal([]byte(rec.ObservationJSON), &m); err == nil {
		if role, ok := m["source_role"].(string); ok && role != "" {
			return role
		}
	}
	if rec.ObservationRole != "" {
		return rec.ObservationRole
	}
	return "host"
}

// --- 8 KiB Stateless UTF-8 Boundary-Safe Content Pagination ---

type contentCursor struct {
	Algorithm      string               `json:"algorithm"`
	Reference      string               `json:"reference"`
	Revision       string               `json:"revision"`
	Representation string               `json:"representation"`
	DataIdentity   ipc.ReadDataIdentity `json:"data_identity"`
	Offset         int                  `json:"offset"`
	Backwards      bool                 `json:"backwards"`
}

func (s *Server) handleReadContent(ctx context.Context, payload map[string]any) (any, error) {
	if !hasExactKeys(payload, "kind", "reference", "frontier", "revision", "representation", "after") {
		return nil, errInvalidInput()
	}
	reqFrontier, err := parseFrontier(payload["frontier"], false, false)
	if err != nil {
		return nil, err
	}
	if !validRef(payload["reference"], false) || !validRef(payload["revision"], false) || !validRef(payload["after"], true) {
		return nil, parseErrInvalidRead()
	}
	ref := payload["reference"].(string)
	rev := payload["revision"].(string)
	repr, ok := payload["representation"].(string)
	if !ok || (repr != "source_text" && repr != "text" && repr != "semantic_json") {
		return nil, errInvalidInput()
	}

	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}

	offset := 0
	backwards := false
	if afterStr, ok := payload["after"].(string); ok {
		var c contentCursor
		if err := codec.UnmarshalStrict([]byte(afterStr), &c); err != nil ||
			c.Algorithm != "exact_utf8_v1" ||
			c.Reference != ref || c.Revision != rev || c.Representation != repr ||
			c.Offset < 0 || (c.Backwards && c.Offset == 0) {
			return nil, errInvalidInput()
		}
		if c.DataIdentity != state.DataIdentity {
			return map[string]any{"conflict": true}, nil
		}
		offset = c.Offset
		backwards = c.Backwards
	}
	if state.Frontier < *reqFrontier {
		return map[string]any{"conflict": true}, nil
	}

	var (
		fullBytes    []byte
		found        bool
		accessDenied bool
		suppressed   bool
		frontier     = state.Frontier
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		if repr == "source_text" {
			rec, err := lookupSourceRecord(rx, ref, rev)
			if err != nil || rec == nil {
				return err
			}
			allowed, aErr := isSourceRecordReadableTx(rx, rec)
			if aErr != nil {
				return aErr
			}
			if !allowed {
				accessDenied = true
				return nil
			}
			found = true
			if rec.SuppressionRefHash != nil {
				if supps, err := rx.ListSuppressionHashes(); err == nil {
					for _, sh := range supps {
						if sh.RefHash == *rec.SuppressionRefHash {
							suppressed = true
							break
						}
					}
				}
			}
			text := s.readSourceRecordText(ctx, *rec, 16*1024*1024)
			fullBytes = []byte(text)
			return nil
		}
		objText, objJSON, ok, denied, err := lookupRecordPayloadChecked(rx, ref, rev)
		if err != nil {
			return err
		}
		if denied {
			accessDenied = true
			return nil
		}
		if !ok {
			return nil
		}
		found = true
		if repr == "semantic_json" {
			fullBytes = objJSON
		} else {
			fullBytes = objText
		}
		return nil
	}); err != nil {
		return nil, err
	}

	if accessDenied || !found {
		st := "missing"
		if accessDenied {
			st = "access_denied"
		}
		vm := ContentData{State: st, Representation: repr}
		htmlStr, err := s.renderTemplate("content.html", vm)
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"html":            htmlStr,
			"text":            nil,
			"state":           st,
			"previous_cursor": nil,
			"next_cursor":     nil,
			"frontier":        strconv.FormatUint(frontier, 10),
			"total_bytes":     nil,
			"range_start":     nil,
			"range_end":       nil,
		}, nil
	}

	total := len(fullBytes)
	if offset > total {
		return nil, errInvalidInput()
	}
	reqStart := offset
	reqEnd := min(offset+contentChunkBytes, total)
	if backwards {
		reqStart = max(0, offset-contentChunkBytes)
		reqEnd = offset
	}
	sliced, start, end := UTF8Slice(fullBytes, reqStart, reqEnd)

	encodeCur := func(off int, back bool) string {
		b, _ := json.Marshal(contentCursor{
			Algorithm:      "exact_utf8_v1",
			Reference:      ref,
			Revision:       rev,
			Representation: repr,
			DataIdentity:   state.DataIdentity,
			Offset:         off,
			Backwards:      back,
		})
		return string(b)
	}
	var prevCur, nextCur any
	prevStr, nextStr := "", ""
	if start > 0 {
		prevStr = encodeCur(start, true)
		prevCur = prevStr
	}
	if end < total {
		nextStr = encodeCur(end, false)
		nextCur = nextStr
	}

	vm := ContentData{
		State:                      "ready",
		Representation:             repr,
		RangeStart:                 uint64(start),
		RangeEnd:                   uint64(end),
		TotalBytes:                 uint64(total),
		DefaultRetrievalSuppressed: suppressed,
		PreviousCursor:             prevStr,
		NextCursor:                 nextStr,
	}
	htmlStr, err := s.renderTemplate("content.html", vm)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"html":            htmlStr,
		"text":            string(sliced),
		"state":           "ready",
		"previous_cursor": prevCur,
		"next_cursor":     nextCur,
		"frontier":        strconv.FormatUint(frontier, 10),
		"total_bytes":     strconv.Itoa(total),
		"range_start":     strconv.Itoa(start),
		"range_end":       strconv.Itoa(end),
	}, nil
}

// --- Direct Source Links & Revision History ---

const directRelationScanLimit = 4096

type sourceLinksWireCursor struct {
	Algorithm    string               `json:"algorithm"`
	Reference    string               `json:"reference"`
	Revision     string               `json:"revision"`
	Frontier     uint64               `json:"frontier"`
	DataIdentity ipc.ReadDataIdentity `json:"data_identity"`
	Position     string               `json:"position"`
}

func (s *Server) handleReadSources(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "reference", "frontier", "revision", "after", "limit") {
		return nil, errInvalidInput()
	}
	reqFrontier, err := parseFrontier(payload["frontier"], false, false)
	if err != nil {
		return nil, err
	}
	if !validRef(payload["reference"], false) || !validRef(payload["revision"], false) || !validRef(payload["after"], true) {
		return nil, parseErrInvalidRead()
	}
	ref := payload["reference"].(string)
	rev := payload["revision"].(string)
	limit := 32
	if rawLim, exists := payload["limit"]; exists && rawLim != nil {
		n, err := parseExactInt(rawLim)
		if err != nil || n < 1 || n > 32 {
			return nil, errInvalidInput()
		}
		limit = int(n)
	}

	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}

	afterKey := ""
	if afterStr, ok := payload["after"].(string); ok {
		var cur sourceLinksWireCursor
		if err := codec.UnmarshalStrict([]byte(afterStr), &cur); err != nil ||
			cur.Algorithm != "source_revision_reference_metadata_v23" ||
			cur.Reference != ref ||
			cur.Revision != rev ||
			cur.Position == "" {
			return nil, errInvalidInput()
		}
		if cur.DataIdentity != state.DataIdentity || cur.Frontier > state.Frontier {
			return map[string]any{"conflict": true}, nil
		}
		afterKey = cur.Position
	}
	if state.Frontier < *reqFrontier {
		return map[string]any{"conflict": true}, nil
	}

	var (
		frontier uint64
		status   = "ready"
		items    []SourceLinkItemView
		unavail  []UnavailableSourceGroupView
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		if frontier < *reqFrontier {
			return store.ErrConflict
		}
		found, denied, aErr := checkSourceRootAccessTx(rx, ref, rev)
		if aErr != nil {
			return aErr
		}
		if denied {
			status = "access_denied"
			return nil
		}
		if !found {
			status = "missing"
			return nil
		}
		seen := make(map[string]struct{})
		addLink := func(targetRef, objKind string) {
			if targetRef == "" {
				return
			}
			if _, dup := seen[targetRef]; dup {
				return
			}
			seen[targetRef] = struct{}{}
			if ok, lErr := isLinkedTargetReadableTx(rx, targetRef); lErr != nil || !ok {
				return
			}
			if objKind == "" {
				objKind = inferKindFromRef(targetRef)
			}
			items = append(items, SourceLinkItemView{
				StableKey:   targetRef,
				RevisionRef: targetRef,
				ObjectRef:   targetRef,
				PrimaryRef:  targetRef,
				ObjectKind:  objKind,
				Openable:    isOpenableKind(objKind),
				Layer:       MemoryLayer(objKind, ""),
			})
		}

		// Extract direct source/evidence/support references from the object's stored payload.
		if a, err := lookupAtomByRevision(rx, rev); err == nil && a != nil {
			for _, r := range a.SourceObservationRefs {
				addLink(r.String(), "source_observation")
			}
			for _, r := range a.EvidenceRefs {
				addLink(r, "")
			}
			for _, r := range a.SupportsRevisionRefs {
				addLink(r.String(), "atom_revision")
			}
			for _, r := range a.SupersedesRevisionRefs {
				addLink(r.String(), "atom_revision")
			}
			for _, r := range a.ContradictsRevisionRefs {
				addLink(r.String(), "atom_revision")
			}
		} else if pr, _, _, _, err := lookupProcedureByRevision(rx, rev); err == nil && pr != nil {
			for _, r := range pr.Draft.EvidenceRefs {
				addLink(r, "")
			}
			for _, r := range pr.Draft.SupportRevisionRefs {
				addLink(r.String(), "atom_revision")
			}
		} else if ep, err := lookupWorkEpisodeByRevision(rx, rev); err == nil && ep != nil {
			for _, r := range ep.SourceObservationRefs {
				addLink(r.String(), "source_observation")
			}
		} else if dig, err := lookupDigestByID(rx, rev); err == nil && dig != nil {
			for _, r := range dig.SelectedDirectRefs {
				addLink(r, "")
			}
			if dig.EpisodeRevisionID != nil {
				addLink(dig.EpisodeRevisionID.String(), "work_episode")
			}
		} else if prop, err := lookupProposalByRevision(rx, rev); err == nil && prop != nil {
			for _, r := range prop.EvidenceRefs {
				addLink(r, "")
			}
			for _, r := range prop.SourceCohortRefs {
				addLink(r, "")
			}
			if prop.BaseRevisionID != nil {
				baseKind := ""
				switch prop.TargetKind {
				case model.ProposalTargetAtom:
					baseKind = "atom_revision"
				case model.ProposalTargetProcedure:
					baseKind = "procedure_revision"
				case model.ProposalTargetCoreMembership:
					baseKind = "core_membership"
				}
				addLink(prop.BaseRevisionID.String(), baseKind)
			}
		} else if cm, err := lookupCoreMembershipByRevision(rx, rev); err == nil && cm != nil {
			addLink(cm.AtomRevisionID.String(), "atom_revision")
		}

		if rels, err := rx.ListOutgoingRelations(rev, "", directRelationScanLimit); err == nil {
			for _, rel := range rels {
				addLink(rel.TargetID, "")
			}
		}
		if rels, err := rx.ListIncomingRelations(rev, "", directRelationScanLimit); err == nil {
			for _, rel := range rels {
				addLink(rel.SourceID, "")
			}
		}
		if ref != rev {
			if rels, err := rx.ListOutgoingRelations(ref, "", directRelationScanLimit); err == nil {
				for _, rel := range rels {
					addLink(rel.TargetID, "")
				}
			}
		}
		// Attach negative evidence rows if this is a procedure revision.
		negs, err := listProcedureNegativesForRevision(rx, rev)
		if err == nil {
			for _, n := range negs {
				nRepo, nWt := "", ""
				if n.RepositoryID != nil {
					nRepo = *n.RepositoryID
				}
				if n.WorktreeID != nil {
					nWt = *n.WorktreeID
				}
				if ok, aErr := isScopeWithTaskReadableTx(rx, nRepo, nWt, n.TaskID); aErr != nil || !ok {
					continue
				}
				addLink(n.NegativeEvidenceID, "procedure_negative_evidence")
			}
		}
		return nil
	}); err != nil {
		if err == store.ErrConflict {
			return map[string]any{"conflict": true}, nil
		}
		return nil, err
	}

	if status != "ready" {
		htmlStr, err := s.renderTemplate("sources.html", SourcesData{Status: status})
		if err != nil {
			return nil, err
		}
		return map[string]any{
			"html":           htmlStr,
			"frontier":       strconv.FormatUint(frontier, 10),
			"next_cursor":    nil,
			"status":         status,
			"matching_count": nil,
			"count_basis": map[string]any{
				"unit":      "direct_reference_result",
				"accuracy":  "unknown",
				"time_kind": "current",
			},
		}, nil
	}

	totalCount := int64(len(items))
	if afterKey != "" {
		foundIdx := -1
		for i, item := range items {
			if item.StableKey == afterKey {
				foundIdx = i
				break
			}
		}
		if foundIdx < 0 {
			return nil, errInvalidInput()
		}
		items = items[foundIdx+1:]
	}

	var nextCur any
	if len(items) > limit {
		items = items[:limit]
		last := items[len(items)-1]
		if b, mErr := json.Marshal(sourceLinksWireCursor{
			Algorithm:    "source_revision_reference_metadata_v23",
			Reference:    ref,
			Revision:     rev,
			Frontier:     frontier,
			DataIdentity: state.DataIdentity,
			Position:     last.StableKey,
		}); mErr == nil {
			nextCur = string(b)
		}
	}

	htmlStr, err := s.renderTemplate("sources.html", SourcesData{
		Status:        "ready",
		MatchingCount: &totalCount,
		Items:         items,
		Unavailable:   unavail,
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"html":           htmlStr,
		"frontier":       strconv.FormatUint(frontier, 10),
		"next_cursor":    nextCur,
		"status":         "ready",
		"matching_count": strconv.FormatInt(totalCount, 10),
		"count_basis": map[string]any{
			"unit":      "direct_reference_result",
			"accuracy":  "exact",
			"time_kind": "current",
		},
	}, nil
}

func inferKindFromRef(ref string) string {
	switch {
	case strings.HasPrefix(ref, "obs:"):
		return "source_observation"
	case strings.HasPrefix(ref, "src:"):
		return "source_receipt"
	case strings.HasPrefix(ref, "sdig:"):
		return "semantic_digest"
	case strings.HasPrefix(ref, "atom:"):
		return "atom_revision"
	case strings.HasPrefix(ref, "proc:"):
		return "procedure_revision"
	case strings.HasPrefix(ref, "coremem:"):
		return "core_membership"
	case strings.HasPrefix(ref, "proposal:"):
		return "revision_proposal_revision"
	case strings.HasPrefix(ref, "ep:"):
		return "work_episode"
	case strings.HasPrefix(ref, "pneg:"):
		return "procedure_negative_evidence"
	default:
		return "atom_revision"
	}
}

func isOpenableKind(kind string) bool {
	switch kind {
	case "atom_revision", "procedure_revision", "core_membership", "semantic_digest",
		"revision_proposal_revision", "work_episode", "procedure_negative_evidence",
		"procedure_negative_review", "source_receipt", "source_observation":
		return true
	default:
		return false
	}
}

type revisionWireCursor struct {
	Algorithm    string               `json:"algorithm"`
	Reference    string               `json:"reference"`
	Revision     string               `json:"revision"`
	Frontier     uint64               `json:"frontier"`
	DataIdentity ipc.ReadDataIdentity `json:"data_identity"`
	Position     struct {
		UpdatedSeq int64  `json:"updated_seq"`
		RevisionID string `json:"revision_id"`
	} `json:"position"`
}

func (s *Server) handleReadRevisions(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "reference", "frontier", "revision", "after", "limit") {
		return nil, errInvalidInput()
	}
	reqFrontier, err := parseFrontier(payload["frontier"], false, false)
	if err != nil {
		return nil, err
	}
	if !validRef(payload["reference"], false) || !validRef(payload["revision"], false) || !validRef(payload["after"], true) {
		return nil, parseErrInvalidRead()
	}
	ref := payload["reference"].(string)
	rev := payload["revision"].(string)
	limit := 32
	if rawLim, exists := payload["limit"]; exists && rawLim != nil {
		n, err := parseExactInt(rawLim)
		if err != nil || n < 1 || n > 64 {
			return nil, errInvalidInput()
		}
		limit = int(n)
	}

	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}

	var revAfter *store.RevisionCursor
	if afterStr, ok := payload["after"].(string); ok {
		var cur revisionWireCursor
		if err := codec.UnmarshalStrict([]byte(afterStr), &cur); err != nil ||
			cur.Algorithm != "revision_metadata_v1" ||
			cur.Reference != ref ||
			cur.Revision != rev ||
			cur.Position.RevisionID == "" {
			return nil, errInvalidInput()
		}
		if cur.DataIdentity != state.DataIdentity || cur.Frontier > state.Frontier {
			return map[string]any{"conflict": true}, nil
		}
		revAfter = &store.RevisionCursor{
			UpdatedSeq: cur.Position.UpdatedSeq,
			RevisionID: cur.Position.RevisionID,
		}
	}
	if state.Frontier < *reqFrontier {
		return map[string]any{"conflict": true}, nil
	}

	lineageKind, objectID := resolveLineageTarget(ref)
	var (
		frontier   uint64
		status     = "ready"
		items      []RevisionItemView
		nextCur    any
		totalCount int64
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))
		if frontier < *reqFrontier {
			return store.ErrConflict
		}
		found, denied, aErr := checkRecordTargetAccessTx(rx, ref, rev)
		if aErr != nil {
			return aErr
		}
		if denied {
			status = "access_denied"
			return nil
		}
		if !found {
			status = "missing"
			return nil
		}
		if lineageKind == "" {
			// Infer from revision ID in tables.
			lineageKind, objectID = inferLineageFromRevision(rx, rev)
		}
		if lineageKind == "" {
			if revAfter != nil {
				return errInvalidInput()
			}
			return nil
		}
		totalCount, err = rx.CountReadableRevisions(lineageKind, objectID)
		if err != nil {
			return err
		}
		revs, hasMore, err := rx.ListRevisions(lineageKind, objectID, revAfter, limit)
		if err != nil {
			return err
		}
		for _, rv := range revs {
			view := RevisionItemView{
				StableKey:      rv.ObjectID,
				RevisionRef:    rv.RevisionID,
				ObjectKind:     storeKindToObjectKind(rv.Kind),
				SourceEventSeq: uint64(max(rv.UpdatedSeq, 0)),
			}
			switch rv.Kind {
			case "atom":
				var a model.Atom
				if codec.UnmarshalStrict([]byte(rv.PayloadJSON), &a) == nil {
					view.Lifecycle = string(a.LifecycleStatus)
					view.Epistemic = string(a.EpistemicStatus)
					view.Authority = string(a.Authority)
				}
			case "proposal":
				var p model.RevisionProposal
				if codec.UnmarshalStrict([]byte(rv.PayloadJSON), &p) == nil {
					view.Lifecycle = string(p.Status)
				}
			case "procedure":
				if cur, err := rx.GetCurrentProcedure(rv.ObjectID); err == nil && cur != nil && cur.RevisionID == rv.RevisionID {
					view.PublicationState = cur.PublicationState
					if cur.SupportState != nil {
						view.SupportState = *cur.SupportState
					}
				}
			}
			items = append(items, view)
		}
		if hasMore && len(revs) > 0 {
			last := revs[len(revs)-1]
			var nextWire revisionWireCursor
			nextWire.Algorithm = "revision_metadata_v1"
			nextWire.Reference = ref
			nextWire.Revision = rev
			nextWire.Frontier = frontier
			nextWire.DataIdentity = state.DataIdentity
			nextWire.Position.UpdatedSeq = last.UpdatedSeq
			nextWire.Position.RevisionID = last.RevisionID
			if b, mErr := json.Marshal(nextWire); mErr == nil {
				nextCur = string(b)
			}
		}
		return nil
	}); err != nil {
		if err == store.ErrConflict {
			return map[string]any{"conflict": true}, nil
		}
		return nil, err
	}

	htmlStr, err := s.renderTemplate("revisions.html", RevisionsData{
		Status:         status,
		MatchingCount:  totalCount,
		SourceRevision: rev,
		Items:          items,
	})
	if err != nil {
		return nil, err
	}
	var matchingOut any
	if status == "ready" {
		matchingOut = strconv.FormatInt(totalCount, 10)
	}
	return map[string]any{
		"html":           htmlStr,
		"frontier":       strconv.FormatUint(frontier, 10),
		"next_cursor":    nextCur,
		"matching_count": matchingOut,
		"state":          status,
	}, nil
}

func isTaskReadableTx(rx *store.ReadTx, taskID string) (bool, error) {
	return rx.IsTaskReadable(taskID)
}

func isSourceInstanceReadableTx(rx *store.ReadTx, srcInstID string) (bool, error) {
	if srcInstID == "" {
		return true, nil
	}
	stmt, _, err := rx.Conn().Prepare(`
		SELECT COALESCE(resolved_repository_id, ''), COALESCE(resolved_worktree_id, ''),
		       COALESCE(prospective_repository_id, ''), COALESCE(prospective_worktree_id, ''),
		       COALESCE(access_decision, '')
		FROM sessions
		WHERE source_instance_id = ? OR source_key = ?
	`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, srcInstID)
	stmt.BindText(2, srcInstID)
	for stmt.Step() {
		if stmt.ColumnText(4) == "revoked" {
			return false, nil
		}
		ok, aErr := isScopeReadableTx(rx, stmt.ColumnText(0), stmt.ColumnText(1))
		if aErr != nil || !ok {
			return ok, aErr
		}
		ok, aErr = isScopeReadableTx(rx, stmt.ColumnText(2), stmt.ColumnText(3))
		if aErr != nil || !ok {
			return ok, aErr
		}
	}
	if err := stmt.Err(); err != nil {
		return false, err
	}
	recStmt, _, err := rx.Conn().Prepare(`
		SELECT DISTINCT COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM source_records
		WHERE source_instance_id = ?
		  AND (repository_id IS NOT NULL OR worktree_id IS NOT NULL OR task_id IS NOT NULL)
	`)
	if err != nil {
		return false, err
	}
	defer recStmt.Close()
	recStmt.BindText(1, srcInstID)
	for recStmt.Step() {
		ok, aErr := isScopeWithTaskReadableTx(rx, recStmt.ColumnText(0), recStmt.ColumnText(1), recStmt.ColumnText(2))
		if aErr != nil || !ok {
			return ok, aErr
		}
	}
	return true, recStmt.Err()
}

func isSessionReadableTx(rx *store.ReadTx, sessionID, srcInstID string) (bool, error) {
	if srcInstID != "" {
		ok, err := isSourceInstanceReadableTx(rx, srcInstID)
		if err != nil || !ok {
			return ok, err
		}
	}
	if sessionID == "" {
		return true, nil
	}
	stmt, _, err := rx.Conn().Prepare(`
		SELECT COALESCE(resolved_repository_id, ''), COALESCE(resolved_worktree_id, ''),
		       COALESCE(prospective_repository_id, ''), COALESCE(prospective_worktree_id, ''),
		       COALESCE(access_decision, '')
		FROM sessions
		WHERE session_id = ?
	`)
	if err != nil {
		return false, err
	}
	defer stmt.Close()
	stmt.BindText(1, sessionID)
	for stmt.Step() {
		if stmt.ColumnText(4) == "revoked" {
			return false, nil
		}
		ok, aErr := isScopeReadableTx(rx, stmt.ColumnText(0), stmt.ColumnText(1))
		if aErr != nil || !ok {
			return ok, aErr
		}
		ok, aErr = isScopeReadableTx(rx, stmt.ColumnText(2), stmt.ColumnText(3))
		if aErr != nil || !ok {
			return ok, aErr
		}
	}
	if err := stmt.Err(); err != nil {
		return false, err
	}
	epStmt, _, err := rx.Conn().Prepare(`
		SELECT DISTINCT COALESCE(e.repository_id, ''), COALESCE(e.worktree_id, ''),
		       COALESCE(e.task_id, ''),
		       COALESCE(ws.repository_id, ''), COALESCE(ws.worktree_id, '')
		FROM episode_sessions es
		JOIN work_episodes e ON e.episode_id = es.episode_id AND e.is_current = 1
		LEFT JOIN workstreams ws ON ws.workstream_id = e.workstream_id AND ws.is_current = 1
		WHERE es.session_id = ? AND e.lifecycle_status <> 'superseded'
	`)
	if err != nil {
		return false, err
	}
	defer epStmt.Close()
	epStmt.BindText(1, sessionID)
	for epStmt.Step() {
		ok, aErr := isScopeWithTaskReadableTx(rx, epStmt.ColumnText(0), epStmt.ColumnText(1), epStmt.ColumnText(2))
		if aErr != nil || !ok {
			return ok, aErr
		}
		ok, aErr = isScopeReadableTx(rx, epStmt.ColumnText(3), epStmt.ColumnText(4))
		if aErr != nil || !ok {
			return ok, aErr
		}
	}
	if err := epStmt.Err(); err != nil {
		return false, err
	}
	srStmt, _, err := rx.Conn().Prepare(`
		SELECT DISTINCT COALESCE(repository_id, ''), COALESCE(worktree_id, ''), COALESCE(task_id, '')
		FROM source_records
		WHERE source_session_ref = ?
		  AND (repository_id IS NOT NULL OR worktree_id IS NOT NULL OR task_id IS NOT NULL)
	`)
	if err != nil {
		return false, err
	}
	defer srStmt.Close()
	srStmt.BindText(1, sessionID)
	for srStmt.Step() {
		ok, aErr := isScopeWithTaskReadableTx(rx, srStmt.ColumnText(0), srStmt.ColumnText(1), srStmt.ColumnText(2))
		if aErr != nil || !ok {
			return ok, aErr
		}
	}
	return true, srStmt.Err()
}

func checkRecordTargetAccessTx(rx *store.ReadTx, ref, rev string) (found, denied bool, err error) {
	_, _, revFound, revDenied, err := lookupRecordPayloadChecked(rx, rev, rev)
	if err != nil {
		return false, false, err
	}
	if revDenied {
		return true, true, nil
	}
	if ref != "" && ref != rev {
		_, _, refFound, refDenied, err := lookupRecordPayloadChecked(rx, ref, ref)
		if err != nil {
			return false, false, err
		}
		if refDenied {
			return true, true, nil
		}
		return revFound || refFound, false, nil
	}
	return revFound, false, nil
}

func checkNegativeEvidenceAccessTx(rx *store.ReadTx, id string) (found, denied bool, err error) {
	stmt, _, err := rx.Conn().Prepare(`
		SELECT COALESCE(repository_id, ''), COALESCE(worktree_id, ''),
		       COALESCE(task_id, ''), COALESCE(procedure_revision_id, '')
		FROM procedure_negative_evidence
		WHERE negative_evidence_id = ? OR latest_review_id = ?
		LIMIT 1
	`)
	if err != nil {
		return false, false, err
	}
	stmt.BindText(1, id)
	stmt.BindText(2, id)
	if !stmt.Step() {
		stepErr := stmt.Err()
		stmt.Close()
		return false, false, stepErr
	}
	repoID, wtID, taskID, procRevID := stmt.ColumnText(0), stmt.ColumnText(1), stmt.ColumnText(2), stmt.ColumnText(3)
	stmt.Close()
	ok, aErr := isScopeWithTaskReadableTx(rx, repoID, wtID, taskID)
	if aErr != nil {
		return false, false, aErr
	}
	if ok && procRevID != "" {
		if pr, pRID, pWID, _, _, _, pErr := lookupProcedureWithScope(rx, procRevID); pErr == nil && pr != nil {
			ok, aErr = isModelScopeReadableTx(rx, pRID, pWID, "", pr.Draft.Scope)
			if aErr != nil {
				return false, false, aErr
			}
		}
	}
	return true, !ok, nil
}

func checkSourceRootAccessTx(rx *store.ReadTx, ref, rev string) (found, denied bool, err error) {
	found, denied, err = checkRecordTargetAccessTx(rx, ref, rev)
	if err != nil || denied {
		return found, denied, err
	}
	if rec, sErr := lookupSourceRecord(rx, ref, rev); sErr != nil {
		return false, false, sErr
	} else if rec != nil {
		ok, aErr := isSourceRecordReadableTx(rx, rec)
		if aErr != nil {
			return false, false, aErr
		}
		if !ok {
			return true, true, nil
		}
		found = true
	}
	for _, id := range []string{rev, ref} {
		if id == "" {
			continue
		}
		nFound, nDenied, nErr := checkNegativeEvidenceAccessTx(rx, id)
		if nErr != nil {
			return false, false, nErr
		}
		if nDenied {
			return true, true, nil
		}
		if nFound {
			found = true
		}
	}
	return found, false, nil
}

func isLinkedTargetReadableTx(rx *store.ReadTx, targetRef string) (bool, error) {
	if targetRef == "" {
		return false, nil
	}
	if rec, err := lookupSourceRecord(rx, targetRef, targetRef); err != nil {
		return false, err
	} else if rec != nil {
		return isSourceRecordReadableTx(rx, rec)
	}
	_, _, _, denied, err := lookupRecordPayloadChecked(rx, targetRef, targetRef)
	if err != nil {
		return false, err
	}
	if denied {
		return false, nil
	}
	_, nDenied, err := checkNegativeEvidenceAccessTx(rx, targetRef)
	if err != nil {
		return false, err
	}
	return !nDenied, nil
}

func resolveLineageTarget(ref string) (kind, objectID string) {
	switch {
	case strings.HasPrefix(ref, "atom:"):
		return "atom", ref
	case strings.HasPrefix(ref, "proc:"):
		return "procedure", ref
	case strings.HasPrefix(ref, "proposal:"):
		return "proposal", ref
	case strings.HasPrefix(ref, "coremem:"):
		return "core_membership", ref
	case strings.HasPrefix(ref, "sdig:"):
		return "semantic_digest", ref
	default:
		return "", ""
	}
}
