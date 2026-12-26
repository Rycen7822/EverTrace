package web

import (
	"context"
	"strconv"
	"strings"

	"evertrace/core/codec"
	"evertrace/core/model"
	"evertrace/storage/store"
)

func formatSectionCount(count *int64, complete bool, unit string) string {
	if count == nil {
		return "数量未知"
	}
	prefix := ""
	if !complete {
		prefix = "至少 "
	}
	return prefix + strconv.FormatInt(*count, 10) + " " + unit
}

var overviewGenObservationLabels = map[string]string{
	"no_inputs":                         "所选范围暂无可整理的工作片段输入。",
	"llm_disabled":                      "当前配置未启用大模型增强整理。",
	"episode_enrichment_disabled":       "当前配置未启用片段摘要增强。",
	"work_in_progress":                  "仍有进行中的工作片段，将在闭合后自动生成摘要。",
	"last_attempt_budget_exhausted":     "最近一次整理触发了每日预算上限。",
	"last_attempt_provider_unavailable": "最近一次整理时模型服务暂不可用。",
	"not_read":                          "部分后台生成状态暂未读取完成。",
}

func (s *Server) handleReadOverview(ctx context.Context, payload map[string]any) (any, error) {
	if !hasOnlyKeys(payload, "kind", "query", "expected_frontier") {
		return nil, errInvalidInput()
	}
	expectedFrontier, err := parseFrontier(payload["expected_frontier"], true, false)
	if err != nil {
		return nil, err
	}

	sel := normalizedScope{Kind: "all"}
	includeGlobal := false
	var timeRange *normalizedTimeRange
	limit := 8
	if rawQ, exists := payload["query"]; exists && rawQ != nil {
		qm, ok := rawQ.(map[string]any)
		if !ok || !hasOnlyKeys(qm, "selection", "include_global", "time_range", "limit") {
			return nil, errInvalidInput()
		}
		if rawSel, ok := qm["selection"]; ok && rawSel != nil {
			sel, err = normalizeScopeInput(rawSel, false)
			if err != nil {
				return nil, err
			}
		}
		if rawIG, ok := qm["include_global"]; ok && rawIG != nil {
			b, ok := rawIG.(bool)
			if !ok {
				return nil, errInvalidInput()
			}
			includeGlobal = b
		}
		if rawTR, ok := qm["time_range"]; ok && rawTR != nil {
			timeRange, err = normalizeTimeRangeInput(rawTR)
			if err != nil {
				return nil, err
			}
		}
		if rawLim, ok := qm["limit"]; ok && rawLim != nil {
			n, err := parseExactInt(rawLim)
			if err != nil || n < 1 || n > 32 {
				return nil, errInvalidInput()
			}
			limit = int(n)
		}
	}

	useEvent := timeRange != nil && timeRange.Basis == "event"
	order := "recorded_newest"
	if useEvent {
		order = "event_newest"
	}

	var (
		frontier       uint64
		scopeAvailable bool
		summaries      []memoryCardRow
		changes        []memoryCardRow
		workRes        = &store.OverviewWorkResult{}
		reviewRes      = &store.OverviewReviewResult{}
		summaryTotal   int64
		formalTotal    int64
		reviewList     []ListItemView
		unresolvedList []ListItemView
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

		baseQ := normalizedMemoryQuery{
			Selection:     sel,
			IncludeGlobal: includeGlobal,
			Order:         order,
			TimeRange:     timeRange,
		}
		sQ := baseQ
		sQ.Kind = "summaries"
		sRaw, sAvail, err := s.queryRawMemories(rx, sQ)
		if err != nil {
			return err
		}
		summaryTotal = int64(len(sRaw))
		if len(sRaw) > limit {
			sRaw = sRaw[:limit]
		}
		summaries = s.enrichMemoryItems(rx, sRaw)

		fQ := baseQ
		fQ.Kind = "facts_and_constraints"
		fRaw, fAvail, err := s.queryRawMemories(rx, fQ)
		if err != nil {
			return err
		}
		mQ := baseQ
		mQ.Kind = "methods"
		mRaw, mAvail, err := s.queryRawMemories(rx, mQ)
		if err != nil {
			return err
		}
		scopeAvailable = sAvail && fAvail && mAvail
		formalTotal = int64(len(fRaw) + len(mRaw))

		mergedRaw := make([]store.MemoryBrowseItem, 0, len(fRaw)+len(mRaw))
		mergedRaw = append(mergedRaw, fRaw...)
		mergedRaw = append(mergedRaw, mRaw...)
		sortMemoryBrowseItems(mergedRaw, order)
		if len(mergedRaw) > limit {
			mergedRaw = mergedRaw[:limit]
		}
		changes = s.enrichMemoryItems(rx, mergedRaw)

		if !scopeAvailable {
			return nil
		}

		workQ := store.OverviewWorkQuery{
			SelectionKind: sel.Kind,
			RepositoryID:  sel.RepositoryID,
			WorktreeID:    sel.WorktreeID,
			TaskID:        sel.TaskID,
			IncludeGlobal: includeGlobal,
			UseEventTime:  useEvent,
			Limit:         limit,
		}
		revQ := store.OverviewReviewQuery{
			SelectionKind: sel.Kind,
			RepositoryID:  sel.RepositoryID,
			WorktreeID:    sel.WorktreeID,
			TaskID:        sel.TaskID,
			IncludeGlobal: includeGlobal,
			UseEventTime:  useEvent,
			Limit:         limit,
		}
		if timeRange != nil {
			workQ.TimeBasis = timeRange.Basis
			workQ.FromTimeUS = timeRange.FromUS
			workQ.UntilTimeUS = timeRange.UntilUS
			revQ.TimeBasis = timeRange.Basis
			revQ.FromTimeUS = timeRange.FromUS
			revQ.UntilTimeUS = timeRange.UntilUS
		}

		workRes, err = rx.ListOverviewWorkQuery(workQ)
		if err != nil {
			return err
		}
		for _, wi := range workRes.Items {
			ep := wi.Episode
			var epModel model.WorkEpisode
			_ = codec.UnmarshalStrict([]byte(ep.PayloadJSON), &epModel)
			title := epModel.PhaseContract.PhaseLabel
			if title == "" {
				title = epModel.PhaseContract.LocalGoal
			}
			var excerptParts []string
			if epModel.PhaseContract.LocalGoal != "" && epModel.PhaseContract.LocalGoal != title {
				excerptParts = append(excerptParts, epModel.PhaseContract.LocalGoal)
			}
			if len(epModel.OpenLoops) > 0 {
				excerptParts = append(excerptParts, strings.Join(epModel.OpenLoops, "\n"))
			}
			prev := makeCardPreview(title, strings.Join(excerptParts, "\n"), "stored_value", "", false, false)
			row := memoryCardRow{
				item: store.MemoryBrowseItem{
					RowID:        "work_episode:" + ep.RevisionID,
					Kind:         "work_episode",
					ObjectID:     ep.EpisodeID,
					RevisionID:   ep.RevisionID,
					RepositoryID: ep.RepositoryID,
					WorktreeID:   ep.WorktreeID,
					OccurredAtUS: ep.OccurredAtUS,
					UpdatedSeq:   ep.UpdatedSeq,
				},
				objectKind:  "work_episode",
				preview:     prev,
				scopeRef:    scopeRefFromCols("task", &ep.TaskID, ep.RepositoryID, ep.WorktreeID),
				eventTimeUS: ep.OccurredAtUS,
			}
			unresolvedList = append(unresolvedList, row.toListItemView(nil))
		}

		reviewRes, err = rx.ListOverviewReviewPage(revQ)
		if err != nil {
			return err
		}
		for _, it := range reviewRes.Items {
			reviewList = append(reviewList, inboxItemToListItemView(it))
		}
		return nil
	}); err != nil {
		if err == store.ErrConflict {
			return map[string]any{"conflict": true}, nil
		}
		return nil, err
	}

	if len(summaries) > limit {
		summaries = summaries[:limit]
	}
	summaryViews := make([]ListItemView, 0, len(summaries))
	for _, r := range summaries {
		summaryViews = append(summaryViews, r.toListItemView(nil))
	}
	changeViews := make([]ListItemView, 0, len(changes))
	for _, r := range changes {
		changeViews = append(changeViews, r.toListItemView(nil))
	}

	loopCount := workRes.LoopCount
	reviewCount := reviewRes.TotalCount

	var genTexts []string
	var lastRunView *OverviewLastRunView
	if summaryTotal == 0 {
		if workRes.WorkCount == 0 {
			genTexts = append(genTexts, overviewGenObservationLabels["no_inputs"])
		}
		if s.cfgMgr != nil {
			cfg := s.cfgMgr.Admit().Config()
			if !cfg.Llm.Enabled {
				genTexts = append(genTexts, overviewGenObservationLabels["llm_disabled"])
			}
		}
		if workRes.OpenWorkCount > 0 {
			genTexts = append(genTexts, overviewGenObservationLabels["work_in_progress"])
		}
		for _, wi := range workRes.Items {
			if wi.LastRun != nil {
				ts := wi.LastRun.CreatedAtUS
				lastRunView = &OverviewLastRunView{
					RunID:       wi.LastRun.DerivationRunID,
					Status:      wi.LastRun.Status,
					CreatedAtUS: &ts,
				}
				break
			}
		}
		if len(genTexts) == 0 {
			genTexts = append(genTexts, overviewGenObservationLabels["not_read"])
		}
	}

	ovData := OverviewData{
		Frontier:       strconv.FormatUint(frontier, 10),
		ScopeAvailable: scopeAvailable,
		Complete:       scopeAvailable,
		Sections: []OverviewSectionView{
			{
				Key:            "summaries",
				LayerCode:      "L1",
				LayerTone:      "l1",
				Title:          "近期工作摘要",
				CountText:      formatSectionCount(&summaryTotal, true, "条"),
				List:           ListData{Items: summaryViews, Surface: "explorer", EmptyMessage: "当前范围暂无工作摘要。"},
				ShowGeneration: summaryTotal == 0,
			},
			{
				Key:       "changes",
				LayerCode: "L2/L3",
				LayerTone: "l2",
				Title:     "近期记忆与方法变更",
				CountText: formatSectionCount(&formalTotal, true, "条"),
				List:      ListData{Items: changeViews, Surface: "explorer", EmptyMessage: "当前范围暂无长期记忆或方法变更。"},
			},
			{
				Key:       "unresolved",
				LayerCode: "L1",
				LayerTone: "l1",
				Title:     "未解决事项",
				CountText: formatSectionCount(&loopCount, true, "项"),
				List:      ListData{Items: unresolvedList, Surface: "explorer", EmptyMessage: "当前没有未解决事项。"},
			},
			{
				Key:       "reviews",
				LayerCode: "L2/L3",
				LayerTone: "l2",
				Title:     "待审核项目",
				CountText: formatSectionCount(&reviewCount, true, "项"),
				List:      ListData{Items: reviewList, Surface: "inbox", EmptyMessage: "当前没有待审核项目。"},
			},
		},
		Generation: OverviewGenerationView{
			ObservationTexts: genTexts,
			LastRun:          lastRunView,
		},
	}

	htmlStr, err := s.renderTemplate("overview.html", ovData)
	if err != nil {
		return nil, err
	}

	observedAtUS := s.now().UnixMicro()
	queryOut := map[string]any{
		"selection":      sel.toMap(),
		"include_global": includeGlobal,
		"time_range":     timeRange.present(),
		"limit":          limit,
	}
	return map[string]any{
		"html":            htmlStr,
		"frontier":        strconv.FormatUint(frontier, 10),
		"observed_at_us":  strconv.FormatInt(observedAtUS, 10),
		"observed_label":  FormatLocalTimeUS(observedAtUS, true),
		"query":           queryOut,
		"scope_available": scopeAvailable,
		"complete":        scopeAvailable,
	}, nil
}

func inboxItemToListItemView(it store.InboxItem) ListItemView {
	if it.ItemKind == "proposal" {
		var p model.RevisionProposal
		if err := codec.UnmarshalStrict([]byte(it.PayloadJSON), &p); err == nil {
			prev := buildPreviewForProposal(p)
			pillLabel, pillTone := pillForObjectKind("revision_proposal_revision", string(p.TargetKind))
			return ListItemView{
				StableKey:    it.RowID,
				RevisionRef:  p.ProposalRevisionID.String(),
				ObjectKind:   "revision_proposal_revision",
				ObjectRef:    p.ProposalID.String(),
				Layer:        MemoryLayer("revision_proposal_revision", string(p.TargetKind)),
				PillLabel:    pillLabel,
				PillTone:     pillTone,
				ExplicitAdd:  prev.ExplicitAdd,
				SubtypeBadge: prev.Badge,
				Proposal: &ListProposalSummary{
					Status:      string(p.Status),
					Operation:   string(p.Operation),
					Eligibility: string(p.Eligibility),
					TargetKind:  string(p.TargetKind),
				},
				PreviewState:    prev.State,
				PreviewTitle:    prev.Title,
				PreviewExcerpt:  prev.Excerpt,
				FallbackHeading: "待审提案 · " + ShortRef(p.ProposalID.String()),
				ReviewReason:    &ReviewReasonView{Kind: "proposal", Status: string(p.Status), Eligibility: string(p.Eligibility)},
				MetaLine:        firstNonEmpty(FormatUUID7Time(p.ProposalRevisionID.String(), false), ShortRef(p.ProposalID.String())),
			}
		}
	}
	kind := it.ItemKind
	return ListItemView{
		StableKey:       it.RowID,
		RevisionRef:     it.ObjectID,
		ObjectKind:      kind,
		ObjectRef:       it.ObjectID,
		Layer:           MemoryLayer(kind, ""),
		PillLabel:       TranslateEnum(kind),
		PillTone:        "atom",
		PreviewState:    "unsupported",
		FallbackHeading: TranslateEnum(kind) + " · " + ShortRef(it.ObjectID),
		MetaLine:        ShortRef(it.ObjectID),
	}
}
