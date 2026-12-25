package web

import (
	"context"
	"strconv"
	"strings"

	"evertrace/internal/governance"
	"evertrace/internal/model"
)

const (
	searchPageSize    = 8
	searchHitLimit    = 32
	searchCursorBytes = 80 * 1024
)

var searchContextFieldHints = []KeyLabel{
	{Key: "task_kind", Label: "任务类型"},
	{Key: "phase_kind", Label: "工作阶段"},
	{Key: "toolchain", Label: "工具链"},
	{Key: "project_family", Label: "项目类型"},
	{Key: "agent_kind", Label: "代理类型"},
	{Key: "operation_kind", Label: "操作类型"},
	{Key: "artifact_kind", Label: "产物类型"},
	{Key: "environment_profile", Label: "运行环境"},
	{Key: "verifier_state", Label: "验证状态"},
	{Key: "failure_signature", Label: "失败特征"},
	{Key: "experiment_state", Label: "实验状态"},
	{Key: "revision_active", Label: "是否当前有效"},
	{Key: "phase", Label: "阶段名"},
	{Key: "worktree_lineage", Label: "分支谱系"},
	{Key: "artifact_version", Label: "产物版本"},
}

var searchContextFieldsOrder = []string{
	"agent_kind", "task_kind", "project_family", "toolchain", "operation_kind", "phase_kind", "artifact_kind",
	"environment_profile", "revision_active", "verifier_state", "phase", "failure_signature", "worktree_lineage",
	"artifact_version", "experiment_state",
}

var searchContextFieldsSet = func() map[string]bool {
	m := make(map[string]bool, len(searchContextFieldsOrder))
	for _, k := range searchContextFieldsOrder {
		m[k] = true
	}
	return m
}()

var searchTextFields = map[string]bool{
	"targets": true, "literals": true, "exact_identifiers": true, "context": true,
	"previous_context": true, "from_us": true, "until_us": true, "as_of_us": true,
	"sequence_source": true, "sequence": true,
}

var searchObjectKindLabels = map[string]string{
	"evidence_surface":           "L0 原始对话",
	"work_episode":               "L1 工作片段",
	"semantic_digest":            "L1 片段摘要",
	"atom_revision":              "L2 长期记忆",
	"procedure_revision":         "L2 已沉淀方法",
	"revision_proposal_revision": "L2 待确认提案",
	"core_membership":            "L3 核心规则",
	"work_artifact":              "关联产物",
}

// All 39 degraded warning translations matching search.py:WARNINGS verbatim.
var searchWarnings = map[string]string{
	"scope_unresolved":                        "无法确定所选范围，请重新选择。",
	"source_read_restricted":                  "所选范围或部分来源当前不可读。",
	"search_source_text_unavailable":          "有来源记录，但原文尚不可检索。",
	"search_access_unavailable":               "当前无法核对访问权限。",
	"search_applicability_context_incomplete": "适用性条件不足。",
	"search_relation_source_unavailable":      "部分关系缺原件。",
	"search_projection_stale":                 "索引尚未追平。",
	"search_work_assignment_unproven":         "部分工作归属尚未完成物理验证。",
	"fts_unavailable":                         "全文索引暂不可用。",
	"fts_deadline_exhausted":                  "全文检索到达时限，只显示已核对部分。",
	"search_deadline_exhausted":               "本次搜索超时。",
	"search_cursor_budget_exhausted":          "本次翻页预算已用完，请重新搜索。",
	"retrieval_budget_exhausted":              "已到检索预算，只显示已核对的部分。",
	"latency_budget_exhausted":                "已到响应时限，仅返回当前已确认结果。",
	"normative_resolution_incomplete":         "部分约束规则尚未完成解析或归属核对。",
	"normative_candidate_budget_exhausted":    "约束规则候选预算已用完。",
	"normative_channel_unavailable":           "约束规则读取通道暂不可用。",
	"normative_deadline_exhausted":            "约束规则解析到达时限。",
	"recall_source_channel_unavailable":       "召回历史读取通道暂不可用。",
	"recall_source_deadline_exhausted":        "召回历史检索到达时限。",
	"recall_source_budget_exhausted":          "召回历史候选预算已用完。",
	"evidence_channel_budget_exhausted":       "证据通道预算已用完。",
	"evidence_structured_unavailable":         "结构化证据索引暂不可用。",
	"evidence_structured_deadline_exhausted":  "结构化证据检索到达时限。",
	"target_anchor_channel_unavailable":       "精确目标通道暂不可用。",
	"target_anchor_deadline_exhausted":        "精确目标检索到达时限。",
	"temporal_operand_ambiguous":              "时间条件存在歧义，未作猜测补全。",
	"query_polarity_unverified":               "查询否定极性未通过校验，未采信否定约束。",
	"query_redacted":                          "查询词已被脱敏，无法按敏感词精确检索。",
	"protected_facet_unverifiable":            "受保护筛选条件当前无法核验。",
	"source_retrieval_partial":                "部分来源原文仅完成局部核对。",
	"count_domain_unverified":                 "无法证明完整计数范围。",
	"temporal_ordering_unverified":            "无法可靠确定时间顺序。",
	"timeline_ordering_unavailable":           "证据没有可比较的时间线。",
	"latest_ordering_unavailable":             "证据不足以确定最新项。",
	"recorded_at_fallback":                    "顺序采用录入时间，不代表事件先后。",
	"project_policy_support_unavailable":      "缺少项目规则的加载证明。",
	"source_snippet_truncated":                "部分引文已截断。",
	"answer_pack_budget_exhausted":            "命中较多，已优先展示最相关结果。",
}

var searchStatusLabels = map[governance.RetrievalCompleteness]string{
	governance.RetrievalComplete:   "已读取",
	governance.RetrievalPartial:    "结果不完整",
	governance.RetrievalConflicted: "证据有冲突",
	governance.RetrievalUnknown:    "结果未知",
}

func buildSearchFormData() SearchFormData {
	opts := map[string]SearchOptionGroup{
		"object_kind": {
			Key: "object_kind", Title: "内容类型", BlankLabel: "全部内容",
			Values: []KeyLabel{
				{Key: "evidence_surface", Label: "L0 原始对话"},
				{Key: "work_episode", Label: "L1 工作片段"},
				{Key: "semantic_digest", Label: "L1 片段摘要"},
				{Key: "atom_revision", Label: "L2 长期记忆"},
				{Key: "procedure_revision", Label: "L2 已沉淀方法"},
				{Key: "revision_proposal_revision", Label: "L2 待确认提案"},
				{Key: "core_membership", Label: "L3 核心规则"},
				{Key: "work_artifact", Label: "关联产物"},
			},
		},
		"answer_shape": {
			Key: "answer_shape", Title: "结果形式", HasDefault: true, DefaultValue: "source_snippet",
			Values: []KeyLabel{
				{Key: "source_snippet", Label: "命中片段"},
				{Key: "entity_list", Label: "条目列表"},
				{Key: "count", Label: "数量统计"},
				{Key: "timeline", Label: "时间线"},
				{Key: "latest", Label: "最新结果"},
				{Key: "temporal_comparison", Label: "双目标对比"},
			},
		},
		"count_unit": {
			Key: "count_unit", Title: "计数单位", BlankLabel: "不计数",
			Values: []KeyLabel{
				{Key: "source_observation", Label: "对话记录"},
				{Key: "object_revision", Label: "记忆条目"},
			},
		},
		"source_boundary": {
			Key: "source_boundary", Title: "来源角色", BlankLabel: "不限",
			Values: []KeyLabel{
				{Key: "user", Label: "用户"},
				{Key: "assistant", Label: "助手"},
				{Key: "tool", Label: "工具"},
				{Key: "host", Label: "客户端"},
				{Key: "imported", Label: "导入"},
				{Key: "project_policy", Label: "项目策略"},
				{Key: "objective_evidence", Label: "客观证据"},
				{Key: "agent_inferred", Label: "模型归纳"},
			},
		},
		"statement_role": {
			Key: "statement_role", Title: "内容性质", BlankLabel: "不限",
			Values: []KeyLabel{
				{Key: "observed_symptom", Label: "遇到的问题"},
				{Key: "desired_outcome", Label: "期望结果"},
				{Key: "hypothesis", Label: "假设"},
				{Key: "disputed_claim", Label: "争议说法"},
				{Key: "explicit_constraint", Label: "明确约束"},
				{Key: "other", Label: "其他"},
			},
		},
		"temporal_mode": {
			Key: "temporal_mode", Title: "版本范围", HasDefault: true, DefaultValue: "any",
			Values: []KeyLabel{
				{Key: "current", Label: "仅当前版本"},
				{Key: "any", Label: "包含历史版本"},
			},
		},
		"time_domain": {
			Key: "time_domain", Title: "时间依据", BlankLabel: "自动判断",
			Values: []KeyLabel{
				{Key: "event_time", Label: "发生时间"},
				{Key: "source_sequence", Label: "同对话内顺序"},
				{Key: "validity_start", Label: "生效时间"},
				{Key: "supersession", Label: "替换时间"},
			},
		},
		"lifecycle_boundary": {
			Key: "lifecycle_boundary", Title: "有效状态", BlankLabel: "不限",
			Values: []KeyLabel{
				{Key: "active", Label: "有效中"},
				{Key: "terminal", Label: "已结束"},
			},
		},
		"capture_completeness": {
			Key: "capture_completeness", Title: "记录完整度", BlankLabel: "不限",
			Values: []KeyLabel{
				{Key: "complete", Label: "完整"},
				{Key: "partial", Label: "部分缺失"},
				{Key: "opaque", Label: "无法解析"},
			},
		},
		"publication": {
			Key: "publication", Title: "方法状态", BlankLabel: "不限",
			Values: []KeyLabel{
				{Key: "active_probationary", Label: "试用中"},
				{Key: "active_stable", Label: "已稳定"},
				{Key: "review_hold", Label: "待复核"},
				{Key: "suspended", Label: "已停用"},
				{Key: "rolled_back", Label: "已回滚"},
				{Key: "superseded", Label: "已被替代"},
			},
		},
		"support": {
			Key: "support", Title: "验证状态", BlankLabel: "不限",
			Values: []KeyLabel{
				{Key: "valid", Label: "有效"},
				{Key: "revalidation_pending", Label: "待复验"},
				{Key: "insufficient", Label: "依据不足"},
				{Key: "invalidated", Label: "已失效"},
			},
		},
		"authority": {
			Key: "authority", Title: "权威来源", BlankLabel: "不限",
			Values: []KeyLabel{
				{Key: "user_explicit", Label: "用户明确授权"},
				{Key: "project_policy", Label: "项目策略"},
				{Key: "objective_evidence", Label: "客观证据"},
				{Key: "agent_inferred", Label: "模型归纳"},
				{Key: "imported_claim", Label: "导入声明"},
			},
		},
		"relation": {
			Key: "relation", Title: "关联关系", BlankLabel: "不限",
			Values: []KeyLabel{
				{Key: "procedure_to_usage,usage_to_verified_result", Label: "方法的使用与验证结果"},
				{Key: "procedure_to_usage,usage_to_negative_evidence", Label: "方法的使用与负面反馈"},
				{Key: "atom_supports", Label: "支持关系"},
				{Key: "atom_contradicts", Label: "冲突关系"},
				{Key: "atom_supersedes", Label: "替代关系"},
			},
		},
	}
	return SearchFormData{
		Options:           opts,
		ContextFieldHints: searchContextFieldHints,
	}
}

func validSearchOption(key, val string) bool {
	grp, ok := buildSearchFormData().Options[key]
	if !ok {
		return false
	}
	for _, kl := range grp.Values {
		if kl.Key == val {
			return true
		}
	}
	return false
}

func splitSearchLines(v string) ([]string, error) {
	if v == "" {
		return nil, nil
	}
	var out []string
	seen := make(map[string]struct{})
	for _, line := range strings.Split(v, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if len(trimmed) > 512 {
			return nil, errInvalidInput()
		}
		if _, dup := seen[trimmed]; dup {
			return nil, errInvalidInput()
		}
		seen[trimmed] = struct{}{}
		out = append(out, trimmed)
	}
	if len(out) > 32 {
		return nil, errInvalidInput()
	}
	return out, nil
}

func parseSearchContextState(raw string) (model.ConstraintState, error) {
	lines, err := splitSearchLines(raw)
	if err != nil {
		return model.ConstraintState{}, err
	}
	byField := make(map[string]model.ConstraintValue, len(lines))
	for _, line := range lines {
		field, text, ok := strings.Cut(line, "=")
		field = strings.TrimSpace(field)
		text = strings.TrimSpace(text)
		if !ok || !searchContextFieldsSet[field] || len(text) == 0 || len(text) > 256 {
			return model.ConstraintState{}, errInvalidInput()
		}
		if _, dup := byField[field]; dup {
			return model.ConstraintState{}, errInvalidInput()
		}
		if field == "revision_active" {
			if text != "true" && text != "false" {
				return model.ConstraintState{}, errInvalidInput()
			}
			byField[field] = model.BoolValue(text == "true")
		} else {
			byField[field] = model.TextValue(text)
		}
	}
	bindings := make([]model.ConstraintBinding, 0, len(byField))
	for _, k := range searchContextFieldsOrder {
		if val, ok := byField[k]; ok {
			bindings = append(bindings, model.ConstraintBinding{
				Field: model.ConstraintField(k),
				Value: val,
			})
		}
	}
	return model.ConstraintState{Bindings: bindings}, nil
}

func compileSearchTime(filters map[string]string, shape string) (string, []governance.SearchTemporalQualifier, error) {
	mode := firstNonEmpty(filters["temporal_mode"], "any")
	domain := filters["time_domain"]
	parseOptMicros := func(key string) (*int64, error) {
		raw, ok := filters[key]
		if !ok {
			return nil, nil
		}
		return parseSignedMicros(raw)
	}
	start, err := parseOptMicros("from_us")
	if err != nil {
		return "", nil, err
	}
	end, err := parseOptMicros("until_us")
	if err != nil {
		return "", nil, err
	}
	at, err := parseOptMicros("as_of_us")
	if err != nil {
		return "", nil, err
	}
	source, seqRaw := filters["sequence_source"], filters["sequence"]
	if source != "" || seqRaw != "" {
		if source == "" || seqRaw == "" || (domain != "" && domain != "source_sequence") ||
			start != nil || end != nil || at != nil ||
			len(seqRaw) > 20 || !isASCIIDecimal(seqRaw) {
			return "", nil, errInvalidInput()
		}
		seq, err := strconv.ParseUint(seqRaw, 10, 64)
		if err != nil {
			return "", nil, errInvalidInput()
		}
		if _, err := model.ParseSourceObservationID(source); err != nil {
			return "", nil, errInvalidInput()
		}
		return "sequence", []governance.SearchTemporalQualifier{{
			Kind:      "source_sequence_at_most",
			SourceRef: source,
			Sequence:  &seq,
		}}, nil
	}
	if start == nil && end == nil && at == nil {
		if domain != "" {
			if shape != "timeline" && shape != "latest" && shape != "temporal_comparison" {
				return "", nil, errInvalidInput()
			}
			return mode, []governance.SearchTemporalQualifier{{Kind: "order_by", Domain: domain}}, nil
		}
		return mode, nil, nil
	}
	if domain == "" {
		domain = "event_time"
	}
	if (domain != "event_time" && domain != "validity_start") || shape == "temporal_comparison" ||
		(start != nil && *start < 0) || (end != nil && *end < 0) || (at != nil && *at < 0) {
		return "", nil, errInvalidInput()
	}
	measure := "event_time"
	prefix := "event_time"
	if domain == "validity_start" {
		measure = "validity"
		prefix = "validity_starts"
	}
	if at != nil {
		if start != nil || end != nil {
			return "", nil, errInvalidInput()
		}
		return "as_of", []governance.SearchTemporalQualifier{{Kind: measure + "_as_of", AtUS: at}}, nil
	}
	if start != nil && end != nil {
		if *start >= *end {
			return "", nil, errInvalidInput()
		}
		return "interval", []governance.SearchTemporalQualifier{{
			Kind:    measure + "_interval",
			StartUS: start,
			EndUS:   end,
		}}, nil
	}
	if start != nil {
		return "after", []governance.SearchTemporalQualifier{{Kind: prefix + "_after", AtUS: start}}, nil
	}
	return "before", []governance.SearchTemporalQualifier{{Kind: prefix + "_before", AtUS: end}}, nil
}

func compileSearchRequest(body map[string]any) (governance.HumanSearchRequest, error) {
	if !hasExactKeys(body, "text", "selection", "filters", "after") {
		return governance.HumanSearchRequest{}, errInvalidInput()
	}
	sel, err := normalizeScopeInput(body["selection"], false)
	if err != nil || sel.Kind == "unassigned" {
		return governance.HumanSearchRequest{}, errInvalidInput()
	}
	text, ok := body["text"].(string)
	if !ok {
		return governance.HumanSearchRequest{}, errInvalidInput()
	}
	filtersRaw, ok := body["filters"].(map[string]any)
	if !ok {
		return governance.HumanSearchRequest{}, errInvalidInput()
	}
	formOpts := buildSearchFormData().Options
	filters := make(map[string]string, len(filtersRaw))
	for k, v := range filtersRaw {
		_, isOpt := formOpts[k]
		if !isOpt && !searchTextFields[k] {
			return governance.HumanSearchRequest{}, errInvalidInput()
		}
		sv, ok := v.(string)
		if !ok || sv == "" || len(sv) > 8192 {
			return governance.HumanSearchRequest{}, errInvalidInput()
		}
		if isOpt && !validSearchOption(k, sv) {
			return governance.HumanSearchRequest{}, errInvalidInput()
		}
		filters[k] = sv
	}
	var afterPtr *string
	if body["after"] != nil {
		afterStr, ok := body["after"].(string)
		if !ok || len(afterStr) < 56 || len(afterStr) > searchCursorBytes || len(afterStr)%2 != 0 {
			return governance.HumanSearchRequest{}, errInvalidInput()
		}
		for i := 0; i < len(afterStr); i++ {
			c := afterStr[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
				return governance.HumanSearchRequest{}, errInvalidInput()
			}
		}
		afterPtr = &afterStr
	}

	targets, err := splitSearchLines(filters["targets"])
	if err != nil {
		return governance.HumanSearchRequest{}, err
	}
	exactIDs, err := splitSearchLines(filters["exact_identifiers"])
	if err != nil {
		return governance.HumanSearchRequest{}, err
	}
	seenID := make(map[string]struct{})
	var identifiers []string
	for _, id := range append(append([]string(nil), targets...), exactIDs...) {
		if _, dup := seenID[id]; !dup {
			seenID[id] = struct{}{}
			identifiers = append(identifiers, id)
		}
	}
	literals, err := splitSearchLines(filters["literals"])
	if err != nil {
		return governance.HumanSearchRequest{}, err
	}

	text = strings.TrimSpace(text)
	var textParts []string
	if text != "" {
		textParts = append(textParts, text)
	}
	for _, v := range append(append([]string(nil), identifiers...), literals...) {
		if !strings.Contains(text, v) {
			textParts = append(textParts, v)
		}
	}
	combined := strings.Join(textParts, "\n")
	if combined == "" || len(combined) > 8192 || len(identifiers) > 32 {
		return governance.HumanSearchRequest{}, errInvalidInput()
	}

	shape := filters["answer_shape"]
	if shape == "" {
		shape = "source_snippet"
	}
	temporalMode, temporalQualifiers, err := compileSearchTime(filters, shape)
	if err != nil {
		return governance.HumanSearchRequest{}, err
	}
	countUnit := filters["count_unit"]
	if (shape == "count") != (countUnit != "") {
		return governance.HumanSearchRequest{}, errInvalidInput()
	}
	if shape == "temporal_comparison" &&
		(len(targets) != 2 || len(temporalQualifiers) != 1 || temporalQualifiers[0].Kind != "order_by") {
		return governance.HumanSearchRequest{}, errInvalidInput()
	}

	if filters["previous_context"] != "" && filters["context"] == "" {
		return governance.HumanSearchRequest{}, errInvalidInput()
	}

	var states *governance.SearchRecordStates
	if filters["publication"] != "" || filters["support"] != "" || filters["authority"] != "" || filters["context"] != "" {
		states = &governance.SearchRecordStates{}
		if v := filters["publication"]; v != "" {
			states.Publication = &v
		}
		if v := filters["support"]; v != "" {
			states.Support = &v
		}
		if v := filters["authority"]; v != "" {
			a := model.AtomAuthority(v)
			states.Authority = &a
		}
		if v := filters["context"]; v != "" {
			cur, err := parseSearchContextState(v)
			if err != nil {
				return governance.HumanSearchRequest{}, err
			}
			appCtx := &governance.ApplicabilityContextInput{Current: cur}
			if prev := filters["previous_context"]; prev != "" {
				pState, err := parseSearchContextState(prev)
				if err != nil {
					return governance.HumanSearchRequest{}, err
				}
				appCtx.Previous = &pState
			}
			states.ApplicabilityContext = appCtx
		}
	}

	var relReqs []string
	if rawRel := filters["relation"]; rawRel != "" {
		relReqs = strings.Split(rawRel, ",")
	}
	facets := governance.HumanSearchFacets{
		Polarity:             "positive",
		TemporalMode:         temporalMode,
		TemporalQualifiers:   temporalQualifiers,
		LifecycleBoundary:    firstNonEmpty(filters["lifecycle_boundary"], "any"),
		StatementRole:        firstNonEmpty(filters["statement_role"], "unknown"),
		AnswerShape:          &shape,
		TargetAnchors:        targets,
		ExactIdentifiers:     identifiers,
		ConditionLiterals:    literals,
		RelationRequirements: relReqs,
		RecordStates:         states,
	}
	if countUnit != "" {
		facets.CountUnit = &countUnit
	}
	if v := filters["source_boundary"]; v != "" {
		facets.SourceBoundary = &v
	}
	if v := filters["object_kind"]; v != "" {
		facets.ObjectKind = &v
	}
	if v := filters["capture_completeness"]; v != "" {
		facets.CaptureCompleteness = &v
	}

	return governance.HumanSearchRequest{
		Text:      combined,
		Selection: sel.toGovSelection(),
		Facets:    facets,
		Limit:     searchHitLimit,
		Paging: &governance.HumanSearchPaging{
			Limit: searchPageSize,
			After: afterPtr,
		},
	}, nil
}

func buildSearchCitation(hit governance.HumanSearchHit) *SearchCitationLink {
	if hit.RowVariant == governance.SearchVariantEvidenceSurface {
		return &SearchCitationLink{
			Object:   hit.SourceRef,
			Revision: hit.SourceRef,
			Kind:     "source_observation",
		}
	}
	if hit.ObjectKind != nil && isOpenableKind(*hit.ObjectKind) {
		return &SearchCitationLink{
			Object:   hit.SourceRef,
			Revision: hit.CandidateID,
			Kind:     *hit.ObjectKind,
		}
	}
	return nil
}

func (s *Server) handleSearch(ctx context.Context, payload map[string]any) (any, error) {
	req, err := compileSearchRequest(payload)
	if err != nil {
		return nil, err
	}
	page, err := s.ops.Search(ctx, req)
	if err != nil {
		return nil, err
	}
	if _, conflict := page.CursorConflictFrontier(); conflict {
		return map[string]any{"conflict": true}, nil
	}

	candsByID := make(map[string]governance.HumanSearchCandidate, len(page.Result.Candidates))
	for _, c := range page.Result.Candidates {
		candsByID[c.CandidateID] = c
	}

	messages := make([]KeyLabel, 0, len(page.Result.DegradedReasons))
	for _, key := range page.Result.DegradedReasons {
		lbl := searchWarnings[key]
		if lbl == "" {
			lbl = key
		}
		messages = append(messages, KeyLabel{Key: key, Label: lbl})
	}

	hits := make([]SearchHitView, 0, len(page.HitWindow))
	for _, h := range page.HitWindow {
		objKind := ""
		if h.ObjectKind != nil {
			objKind = *h.ObjectKind
		} else if h.RowVariant == governance.SearchVariantEvidenceSurface {
			objKind = "evidence_surface"
		}
		layer := MemoryLayer(objKind, "")
		pillLabel := searchObjectKindLabels[objKind]
		if pillLabel == "" {
			pillLabel = TranslateEnum(objKind)
		}
		// Strip leading "L0 "/"L1 "/"L2 "/"L3 " from PillLabel because Layer tag renders the code!
		if layer != nil {
			pillLabel = strings.TrimPrefix(pillLabel, layer.Code+" ")
		}

		cand, hasCand := candsByID[h.CandidateID]
		cleanedBadge := ""
		snippetText := ""
		if hasCand {
			if h.RowVariant == governance.SearchVariantEvidenceSurface {
				// Preserve literal tags when already sanitized (matches test_multi_host_ui.py!).
				turn := ParseHumanJSONL(cand.Text, true)
				snippetText = turn.Text
			} else {
				cleanedBadge, snippetText = CleanSearchHit(cand.Text)
			}
		}

		citLabel := "查看详情"
		if h.RowVariant == governance.SearchVariantEvidenceSurface {
			citLabel = "查看原对话"
		}

		hits = append(hits, SearchHitView{
			CandidateID:   h.CandidateID,
			SourceRef:     h.SourceRef,
			Layer:         layer,
			PillLabel:     pillLabel,
			CleanedBadge:  cleanedBadge,
			HasCandidate:  hasCand,
			SnippetText:   snippetText,
			CitationLabel: citLabel,
			Citation:      buildSearchCitation(h),
		})
	}

	vm := SearchResultsData{
		Messages:   messages,
		Status:     string(page.Result.Completeness),
		Hits:       hits,
		Projection: strconv.FormatUint(page.Result.ProjectionFrontier, 10),
		Authority:  strconv.FormatUint(page.Result.AuthoritativeFrontier, 10),
	}
	htmlStr, err := s.renderTemplate("search_results.html", vm)
	if err != nil {
		return nil, err
	}

	var nextCur any
	if page.HitPage != nil && page.HitPage.NextCursor != nil {
		nextCur = *page.HitPage.NextCursor
	}
	statusLabel := searchStatusLabels[page.Result.Completeness]
	if statusLabel == "" {
		statusLabel = string(page.Result.Completeness)
	}
	return map[string]any{
		"html":        htmlStr,
		"count":       len(hits),
		"status":      statusLabel,
		"frontier":    strconv.FormatUint(page.Result.AuthoritativeFrontier, 10),
		"next_cursor": nextCur,
	}, nil
}
