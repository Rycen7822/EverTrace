package web

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/edge/ipc"
	"evertrace/storage/store"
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
	if name, ok := pathBasename(cleaned); ok {
		return name
	}
	return cleaned
}

func shortSessionID(sid string) string {
	if len(sid) > 12 {
		return sid[:8]
	}
	return sid
}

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
	expectedFrontier, afterStr, hasAfter, err := parseReadPagingEnvelope(payload, "expected_frontier", true)
	if err != nil {
		return nil, err
	}
	limit, err := parseOptionalLimit(payload, 32, 64)
	if err != nil {
		return nil, err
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
	if hasAfter {
		cur, cErr := parseSourceCatalogCursor(afterStr, q)
		if cErr != nil {
			return nil, cErr
		}
		conflict, cErr := checkCursorState(state, cur.DataIdentity, cur.Frontier, cursorFrontierAtMost, expectedFrontier)
		if cErr != nil {
			return nil, cErr
		}
		if conflict {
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
			ok, aErr := rx.IsRepositoryReadable(q.Selection.RepositoryID)
			if aErr != nil {
				return aErr
			}
			if !ok {
				catalogState = "access_denied"
				return nil
			}
		case "worktree":
			ok, aErr := rx.IsScopeReadable("", q.Selection.WorktreeID, "")
			if aErr != nil {
				return aErr
			}
			if !ok {
				catalogState = "access_denied"
				return nil
			}
		case "task":
			if _, tErr := rx.GetCurrentTask(q.Selection.TaskID); tErr != nil {
				if errors.Is(tErr, store.ErrNotFound) {
					catalogState = "missing"
					return nil
				}
				return tErr
			}
			ok, aErr := rx.IsTaskReadable(q.Selection.TaskID)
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
			nextCursor = marshalCursorJSON(sourceCatalogWireCursor{
				Algorithm:    "scoped_source_metadata_v1",
				Query:        q.toCursorQuery(),
				Frontier:     frontier,
				DataIdentity: state.DataIdentity,
				Position:     page.NextCursor,
			})
		}

		if selectedEntry != nil {
			sessOK, aErr := rx.IsSessionReadable(selectedEntry.SessionID, selectedEntry.SourceInstanceID)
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
	for _, gs := range digestDeltaSpecs(app) {
		if len(gs.items) > 0 {
			counts = append(counts, gs.shortTitle+" "+strconv.Itoa(len(gs.items)))
		}
	}
	if len(app.Omissions) > 0 {
		counts = append(counts, "略过 "+strconv.Itoa(len(app.Omissions)))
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
	expectedFrontier, afterStr, hasAfter, err := parseReadPagingEnvelope(payload, "expected_frontier", true)
	if err != nil {
		return nil, err
	}
	sessionID, ok := payload["session_id"].(string)
	if !ok || !validBoundedText(sessionID, 512) {
		return nil, errInvalidInput()
	}
	var sourceInstanceID *string
	if rawInst, exists := payload["source_instance_id"]; exists && rawInst != nil {
		if !validBoundedText(rawInst, 1024) {
			return nil, errInvalidInput()
		}
		s := rawInst.(string)
		sourceInstanceID = &s
	}
	limit, err := parseOptionalLimit(payload, 12, 32)
	if err != nil {
		return nil, err
	}
	startIndex := 1
	if rawStart, exists := payload["start_index"]; exists && rawStart != nil {
		n, err := parseExactInt(rawStart)
		if err != nil || n < 1 || n > 1_000_000 {
			return nil, errInvalidInput()
		}
		startIndex = int(n)
	}
	descending := true
	if rawDesc, exists := payload["descending"]; exists && rawDesc != nil {
		b, ok := rawDesc.(bool)
		if !ok {
			return nil, errInvalidInput()
		}
		descending = b
	}

	state, err := s.readCurrentState(ctx)
	if err != nil {
		return nil, err
	}

	var afterCursor *store.SessionEpisodeCursor
	if hasAfter {
		var cur sessionEpisodeWireCursor
		if err := codec.UnmarshalStrict([]byte(afterStr), &cur); err != nil ||
			cur.Algorithm != "session_episodes_v1" ||
			cur.SessionID != sessionID ||
			cur.Descending != descending ||
			(cur.SourceInstanceID == nil) != (sourceInstanceID == nil) ||
			(cur.SourceInstanceID != nil && *cur.SourceInstanceID != *sourceInstanceID) {
			return nil, errInvalidInput()
		}
		pos, ok := decodeSessionEpisodePosition(cur.Position)
		if !ok {
			return nil, errInvalidInput()
		}
		conflict, cErr := checkCursorState(state, cur.DataIdentity, cur.Frontier, cursorFrontierAtMost, expectedFrontier)
		if cErr != nil {
			return nil, cErr
		}
		if conflict {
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
		allowed, aErr := rx.IsSessionReadable(sessionID, srcInst)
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
		nextCursor = marshalCursorJSON(sessionEpisodeWireCursor{
			Algorithm:        "session_episodes_v1",
			SessionID:        sessionID,
			SourceInstanceID: sourceInstanceID,
			Frontier:         frontier,
			DataIdentity:     state.DataIdentity,
			Position:         encodeSessionEpisodePosition(epPage.NextCursor),
			Descending:       descending,
		})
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
