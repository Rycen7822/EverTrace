package web

import (
	"context"
	"errors"
	"math"
	"strconv"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

const (
	contentChunkBytes     = 8192
	sourcePreviewMaxBytes = 65536
	archivePreviewBytes   = 1024
)

var sourceHostLabels = map[string]string{
	"codex_rollout_jsonl_v1":  "Codex",
	"codex_session_jsonl":     "Codex",
	"pi_session_jsonl_v1":     "Pi",
	"agy_transcript_jsonl_v1": "AGY",
}

type sourceCatalogEntry struct {
	SourceInstanceID        string `json:"source_instance_id"`
	SourceRevision          string `json:"source_revision"`
	SessionID               string `json:"session_id"`
	ShortSessionID          string `json:"short_session_id"`
	Title                   string `json:"title,omitempty"`
	ProjectName             string `json:"project_name,omitempty"`
	RowTitle                string `json:"row_title"`
	HostLabel               string `json:"host_label"`
	SourceFormat            string `json:"source_format"`
	IsSubagent              bool   `json:"is_subagent,omitempty"`
	BodyState               string `json:"body_state"`
	StartedAtUS             *int64 `json:"started_at_us,omitempty"`
	UpdatedAtUS             *int64 `json:"updated_at_us,omitempty"`
	FileSize                int64  `json:"file_size,omitempty"`
	WorkspaceHint           string `json:"workspace_hint,omitempty"`
	WorkspaceResolutionKind string `json:"workspace_resolution_kind,omitempty"`
	HasArchive              bool   `json:"has_archive"`
	CanQueueImport          bool   `json:"can_queue_import"`
	CanRevokeAccess         bool   `json:"can_revoke_access"`
}

type sourceCatalogGroup struct {
	SessionID string               `json:"session_id"`
	Entries   []sourceCatalogEntry `json:"entries"`
}

func buildSourceCatalogEntry(sess store.Session) sourceCatalogEntry {
	srcInstID := firstNonEmpty(derefStr(sess.SourceInstanceID), sess.SourceKey)
	title := strings.TrimSpace(derefStr(sess.Title))
	wsHint := derefStr(sess.WorkspaceHint)
	projectName := ""
	if cleaned := strings.ReplaceAll(strings.TrimRight(wsHint, "/\\"), "\\", "/"); cleaned != "" {
		if name, ok := pathBasename(cleaned); ok {
			projectName = name
		} else {
			projectName = cleaned
		}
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
	hostLabel = firstNonEmpty(hostLabel, "来源")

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

	bs := sess.BodyState
	hasArchive := bs == "imported" || bs == "partial" || bs == "source_replaced"
	accessDec := derefStr(sess.AccessDecision)
	canRevoke := accessDec != "revoked" && (accessDec != "" || bs == "queued" || bs == "importing" || hasArchive)
	canQueue := bs == "not_imported" || bs == "failed" || bs == "partial" || bs == "source_replaced" || bs == "blocked_unapproved"
	shortSID := sess.SessionID
	if len(shortSID) > 12 {
		shortSID = shortSID[:8]
	}
	return sourceCatalogEntry{
		SourceInstanceID:        srcInstID,
		SourceRevision:          sess.SourceRevision,
		SessionID:               sess.SessionID,
		ShortSessionID:          shortSID,
		Title:                   title,
		ProjectName:             projectName,
		RowTitle:                firstNonEmpty(title, projectName, shortSID),
		HostLabel:               hostLabel,
		SourceFormat:            sess.SourceFormat,
		IsSubagent:              sess.IsSubagent,
		BodyState:               bs,
		StartedAtUS:             sess.StartedAtUS,
		UpdatedAtUS:             updatedUS,
		FileSize:                sess.FileSize,
		WorkspaceHint:           wsHint,
		WorkspaceResolutionKind: sess.WorkspaceResolutionKind,
		HasArchive:              hasArchive,
		CanQueueImport:          canQueue,
		CanRevokeAccess:         canRevoke,
	}
}

type sourceCatalogQueryInput struct {
	Selection        *scopeInput `json:"selection,omitempty"`
	SessionID        *string     `json:"session_id,omitempty"`
	SourceInstanceID *string     `json:"source_instance_id,omitempty"`
	UnassignedOnly   bool        `json:"unassigned_only,omitempty"`
	IncludeSubagents bool        `json:"include_subagents,omitempty"`
	ImportedOnly     bool        `json:"imported_only,omitempty"`
}

type readSourceCatalogReq struct {
	Kind  string                   `json:"kind"`
	Query *sourceCatalogQueryInput `json:"query,omitempty"`
	After *string                  `json:"after,omitempty"`
	Limit int                      `json:"limit,omitempty"`
}

type episodeDigestCard struct {
	Legacy           bool     `json:"legacy,omitempty"`
	SemanticDigestID string   `json:"semantic_digest_id"`
	Status           string   `json:"status"`
	OutcomeScore     *int     `json:"outcome_score,omitempty"`
	CreatedAtUS      int64    `json:"created_at_us,omitempty"`
	Counts           []string `json:"counts,omitempty"`
	PreviewText      string   `json:"preview_text,omitempty"`
}

type episodeCard struct {
	EpisodeID         string              `json:"episode_id"`
	EpisodeRevisionID string              `json:"episode_revision_id"`
	PrimaryDigestID   string              `json:"primary_digest_id,omitempty"`
	EpNum             int                 `json:"ep_num"`
	PhaseKind         string              `json:"phase_kind"`
	PhaseLabel        string              `json:"phase_label"`
	StartedAtUS       *int64              `json:"started_at_us,omitempty"`
	EndedAtUS         *int64              `json:"ended_at_us,omitempty"`
	LifecycleStatus   string              `json:"lifecycle_status"`
	BoundaryStatus    string              `json:"boundary_status"`
	ObservationCount  int                 `json:"observation_count"`
	LocalGoal         string              `json:"local_goal"`
	Digests           []episodeDigestCard `json:"digests,omitempty"`
}

type sessionTimelineResp struct {
	State             string              `json:"state"`
	Frontier          string              `json:"frontier"`
	NextCursor        *string             `json:"next_cursor"`
	PendingUncutCount int64               `json:"pending_uncut_count"`
	Episodes          []episodeCard       `json:"episodes,omitempty"`
	LegacyDigests     []episodeDigestCard `json:"legacy_digests,omitempty"`
	TotalItems        int                 `json:"total_items"`
	TotalPages        int                 `json:"total_pages"`
	PageLimit         int                 `json:"page_limit"`
	Descending        bool                `json:"descending"`
}

func (s *Server) handleReadSourceCatalog(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[readSourceCatalogReq](raw)
	if err != nil {
		return nil, err
	}
	limit, err := clampLimit(req.Limit, 32, 64)
	if err != nil {
		return nil, err
	}
	sel := scopeInput{Kind: "all"}
	var q sourceCatalogQueryInput
	if req.Query != nil {
		q = *req.Query
		if q.Selection != nil {
			if err := q.Selection.validate(false); err != nil {
				return nil, err
			}
			sel = *q.Selection
		}
		if q.SessionID != nil && !validBoundedText(*q.SessionID, 512) {
			return nil, errInvalidInput()
		}
		if q.SourceInstanceID != nil && !validBoundedText(*q.SourceInstanceID, 1024) {
			return nil, errInvalidInput()
		}
	}
	afterPos := derefStr(req.After)
	if req.After != nil && !validRef(afterPos) {
		return nil, errInvalidInput()
	}

	var (
		frontier      uint64
		catalogState  = "ready"
		groups        []sourceCatalogGroup
		selectedEntry *sourceCatalogEntry
		timeline      *sessionTimelineResp
		nextCursor    *string
		totalCount    int64
		entryCount    int
	)
	if err := s.store.WithReadTx(ctx, func(rx *store.ReadTx) error {
		meta, err := rx.GetStoreMeta()
		if err != nil {
			return err
		}
		frontier = uint64(max(meta.SeqCounter, 0))

		switch sel.Kind {
		case "repository":
			if purged, err := rx.IsRepositoryPurged(sel.RepositoryID); err != nil {
				return err
			} else if purged {
				catalogState = "missing"
				return nil
			}
			if ok, err := rx.IsRepositoryReadable(sel.RepositoryID); err != nil {
				return err
			} else if !ok {
				catalogState = "access_denied"
				return nil
			}
		case "worktree":
			if ok, err := rx.IsScopeReadable("", sel.WorktreeID, ""); err != nil {
				return err
			} else if !ok {
				catalogState = "access_denied"
				return nil
			}
		case "task":
			if _, err := rx.GetCurrentTask(sel.TaskID); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					catalogState = "missing"
					return nil
				}
				return err
			}
			if ok, err := rx.IsTaskReadable(sel.TaskID); err != nil {
				return err
			} else if !ok {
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
			UnassignedOnly:   q.UnassignedOnly || sel.Kind == "unassigned",
			RepositoryID:     sel.RepositoryID,
			WorktreeID:       sel.WorktreeID,
			TaskID:           sel.TaskID,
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
		entryCount = len(page.Items)

		groupIdx := make(map[string]int)
		for _, sess := range page.Items {
			entry := buildSourceCatalogEntry(sess)
			if idx, ok := groupIdx[entry.SessionID]; ok {
				groups[idx].Entries = append(groups[idx].Entries, entry)
			} else {
				groupIdx[entry.SessionID] = len(groups)
				groups = append(groups, sourceCatalogGroup{SessionID: entry.SessionID, Entries: []sourceCatalogEntry{entry}})
			}
			if q.SourceInstanceID != nil && entry.SourceInstanceID == *q.SourceInstanceID {
				cp := entry
				selectedEntry = &cp
			}
		}
		if q.SourceInstanceID != nil && selectedEntry == nil {
			exactQ := sq
			exactQ.SourceInstanceID = *q.SourceInstanceID
			exactQ.IncludeSubagents, exactQ.ImportedOnly, exactQ.AfterCursor, exactQ.Limit = true, false, "", 1
			if exactPage, err := rx.ListSourceCatalog(exactQ); err == nil && len(exactPage.Items) == 1 {
				e := buildSourceCatalogEntry(exactPage.Items[0])
				selectedEntry = &e
			}
		}
		if page.HasMore && page.NextCursor != "" {
			c := page.NextCursor
			nextCursor = &c
		}

		if selectedEntry != nil {
			allowed, err := rx.IsSessionReadable(selectedEntry.SessionID, selectedEntry.SourceInstanceID)
			if err != nil {
				return err
			}
			if !allowed {
				timeline = &sessionTimelineResp{
					State: "access_denied", Frontier: strconv.FormatUint(frontier, 10),
					PageLimit: 12, TotalPages: 1, Descending: true,
				}
				return nil
			}
			epPage, err := rx.ListSessionEpisodes(store.SessionEpisodesQuery{
				SessionID: selectedEntry.SessionID, SourceInstanceID: selectedEntry.SourceInstanceID,
				Descending: true, Limit: 12,
			})
			if err != nil {
				return err
			}
			epTotal, _ := rx.CountSessionEpisodes(selectedEntry.SessionID)
			timeline = buildTimelineResp(epPage, int(epTotal), frontier, 12, true)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	var selectedOut *string
	if selectedEntry != nil {
		v := selectedEntry.SourceInstanceID
		selectedOut = &v
	}
	var matchingOut any
	if catalogState == "ready" {
		matchingOut = strconv.FormatInt(totalCount, 10)
	}
	return map[string]any{
		"state":          catalogState,
		"groups":         groups,
		"selected":       selectedEntry,
		"timeline":       timeline,
		"frontier":       strconv.FormatUint(frontier, 10),
		"next_cursor":    nextCursor,
		"count":          entryCount,
		"matching_count": matchingOut,
		"query": map[string]any{
			"selection": sel, "session_id": q.SessionID, "source_instance_id": selectedOut,
			"unassigned_only": q.UnassignedOnly, "include_subagents": q.IncludeSubagents, "imported_only": q.ImportedOnly,
		},
	}, nil
}

func encodeEpisodeCursor(cur *store.SessionEpisodeCursor) *string {
	if cur == nil {
		return nil
	}
	s := "ep:" + strconv.FormatInt(cur.SourceWatermark, 10) + ":" + cur.EpisodeID
	return &s
}

func decodeEpisodeCursor(pos string) (*store.SessionEpisodeCursor, bool) {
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

func buildEpisodeDigestCard(d store.SemanticDigest, legacy bool) episodeDigestCard {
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
			for _, e := range grp {
				if v := strings.TrimSpace(e.Value); v != "" {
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
	return episodeDigestCard{
		Legacy: legacy, SemanticDigestID: d.SemanticDigestID, Status: d.Status,
		OutcomeScore: scorePtr, CreatedAtUS: d.CreatedAtUS, Counts: counts, PreviewText: preview,
	}
}

func buildEpisodeCards(page *store.SessionEpisodesPage, startIndex int, descending bool) ([]episodeCard, []episodeDigestCard) {
	eps := make([]episodeCard, 0, len(page.Items))
	for i, card := range page.Items {
		var ep model.WorkEpisode
		_ = codec.UnmarshalStrict([]byte(card.Episode.PayloadJSON), &ep)
		digests := make([]episodeDigestCard, 0, len(card.Digests))
		primaryDigest := ""
		for _, d := range card.Digests {
			dv := buildEpisodeDigestCard(d, false)
			if primaryDigest == "" {
				primaryDigest = dv.SemanticDigestID
			}
			digests = append(digests, dv)
		}
		epNum := startIndex + i
		if descending {
			epNum = max(1, startIndex-i)
		}
		eps = append(eps, episodeCard{
			EpisodeID: card.Episode.EpisodeID, EpisodeRevisionID: card.Episode.RevisionID,
			PrimaryDigestID: primaryDigest, EpNum: epNum,
			PhaseKind: string(ep.PhaseContract.PhaseKind), PhaseLabel: ep.PhaseContract.PhaseLabel,
			StartedAtUS: card.Episode.StartedAtUS, EndedAtUS: card.Episode.EndedAtUS,
			LifecycleStatus: card.Episode.LifecycleStatus, BoundaryStatus: card.Episode.BoundaryStatus,
			ObservationCount: len(ep.SourceObservationRefs), LocalGoal: ep.PhaseContract.LocalGoal,
			Digests: digests,
		})
	}
	legacy := make([]episodeDigestCard, 0, len(page.LegacyDigests))
	for _, ld := range page.LegacyDigests {
		legacy = append(legacy, buildEpisodeDigestCard(ld, true))
	}
	return eps, legacy
}

func buildTimelineResp(page *store.SessionEpisodesPage, totalCount int, frontier uint64, limit int, descending bool) *sessionTimelineResp {
	totalItems := max(totalCount, len(page.Items))
	if totalItems == 0 {
		totalItems = len(page.LegacyDigests)
	}
	startIdx := 1
	if descending && totalItems > 0 {
		startIdx = totalItems
	}
	eps, legacy := buildEpisodeCards(page, startIdx, descending)
	var nextCur *string
	if page.HasMore && page.NextCursor != nil {
		nextCur = encodeEpisodeCursor(page.NextCursor)
	}
	totalPages := 1
	if limit > 0 && totalItems > limit {
		totalPages = int(math.Ceil(float64(totalItems) / float64(limit)))
	}
	if page.HasMore && totalPages == 1 {
		totalPages = 2
	}
	return &sessionTimelineResp{
		State: "ready", Frontier: strconv.FormatUint(frontier, 10), NextCursor: nextCur,
		PendingUncutCount: page.PendingUncutCount, Episodes: eps, LegacyDigests: legacy,
		TotalItems: totalItems, TotalPages: totalPages, PageLimit: limit, Descending: descending,
	}
}

type readSessionEpisodesReq struct {
	Kind             string  `json:"kind"`
	SessionID        string  `json:"session_id"`
	SourceInstanceID *string `json:"source_instance_id,omitempty"`
	After            *string `json:"after,omitempty"`
	Limit            int     `json:"limit,omitempty"`
	StartIndex       int     `json:"start_index,omitempty"`
	Descending       *bool   `json:"descending,omitempty"`
}

func (s *Server) handleReadSessionEpisodes(ctx context.Context, raw []byte) (any, error) {
	req, err := decodeStrictStruct[readSessionEpisodesReq](raw)
	if err != nil {
		return nil, err
	}
	if !validBoundedText(req.SessionID, 512) {
		return nil, errInvalidInput()
	}
	if req.SourceInstanceID != nil && !validBoundedText(*req.SourceInstanceID, 1024) {
		return nil, errInvalidInput()
	}
	limit, err := clampLimit(req.Limit, 12, 32)
	if err != nil {
		return nil, err
	}
	startIndex := req.StartIndex
	if startIndex == 0 {
		startIndex = 1
	} else if startIndex < 1 || startIndex > 1_000_000 {
		return nil, errInvalidInput()
	}
	descending := true
	if req.Descending != nil {
		descending = *req.Descending
	}
	var afterCursor *store.SessionEpisodeCursor
	if req.After != nil && *req.After != "" {
		pos, ok := decodeEpisodeCursor(*req.After)
		if !ok {
			return nil, errInvalidInput()
		}
		afterCursor = pos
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
		srcInst := derefStr(req.SourceInstanceID)
		allowed, err := rx.IsSessionReadable(req.SessionID, srcInst)
		if err != nil {
			return err
		}
		if !allowed {
			accessDenied = true
			return nil
		}
		epPage, err = rx.ListSessionEpisodes(store.SessionEpisodesQuery{
			SessionID: req.SessionID, SourceInstanceID: srcInst,
			Descending: descending, After: afterCursor, Limit: limit,
		})
		if err != nil {
			return err
		}
		n, _ := rx.CountSessionEpisodes(req.SessionID)
		totalCount = int(n)
		return nil
	}); err != nil {
		return nil, err
	}

	if accessDenied {
		return map[string]any{
			"state": "access_denied", "frontier": strconv.FormatUint(frontier, 10),
			"next_cursor": nil, "count": 0, "matching_count": nil, "pending_uncut_count": int64(0),
		}, nil
	}

	eps, legacy := buildEpisodeCards(epPage, startIndex, descending)
	var nextCur *string
	if epPage.HasMore && epPage.NextCursor != nil {
		nextCur = encodeEpisodeCursor(epPage.NextCursor)
	}
	itemCount := len(eps)
	if itemCount == 0 {
		itemCount = len(legacy)
	}
	if totalCount == 0 {
		totalCount = len(legacy)
	}
	totalCount = max(totalCount, itemCount)
	return map[string]any{
		"state": "ready", "episodes": eps, "legacy_digests": legacy,
		"frontier": strconv.FormatUint(frontier, 10), "next_cursor": nextCur,
		"count": itemCount, "matching_count": strconv.Itoa(totalCount),
		"pending_uncut_count": epPage.PendingUncutCount,
	}, nil
}
