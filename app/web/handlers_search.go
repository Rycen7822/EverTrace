package web

import (
	"context"
	"strconv"
	"strings"

	"evertrace/app/ops"
	"evertrace/core/model"
)

const (
	searchPageSize    = 8
	searchHitLimit    = 32
	searchCursorBytes = 80 * 1024
)

var searchContextFieldsOrder = model.ConstraintFieldOrder()

var searchContextFieldsSet = func() map[string]bool {
	m := make(map[string]bool, len(searchContextFieldsOrder))
	for _, k := range searchContextFieldsOrder {
		m[string(k)] = true
	}
	return m
}()

var searchOptionAllowed = map[string]map[string]bool{
	"object_kind": {
		"evidence_surface": true, "work_episode": true, "semantic_digest": true,
		"atom_revision": true, "procedure_revision": true, "revision_proposal_revision": true,
		"core_membership": true, "work_artifact": true,
	},
	"answer_shape": {
		"source_snippet": true, "entity_list": true, "count": true,
		"timeline": true, "latest": true, "temporal_comparison": true,
	},
	"count_unit": {"source_observation": true, "object_revision": true},
	"source_boundary": {
		"user": true, "assistant": true, "tool": true, "host": true,
		"imported": true, "project_policy": true, "objective_evidence": true, "agent_inferred": true,
	},
	"statement_role": {
		"observed_symptom": true, "desired_outcome": true, "hypothesis": true,
		"disputed_claim": true, "explicit_constraint": true, "other": true,
	},
	"temporal_mode":        {"current": true, "any": true},
	"time_domain":          {"event_time": true, "source_sequence": true, "validity_start": true, "supersession": true},
	"lifecycle_boundary":   {"active": true, "terminal": true},
	"capture_completeness": {"complete": true, "partial": true, "opaque": true},
	"publication": {
		"active_probationary": true, "active_stable": true, "review_hold": true,
		"suspended": true, "rolled_back": true, "superseded": true,
	},
	"support":   {"valid": true, "revalidation_pending": true, "insufficient": true, "invalidated": true},
	"authority": {"user_explicit": true, "project_policy": true, "agent_inferred": true},
	"relation":  {"atom_supports": true, "atom_contradicts": true, "atom_supersedes": true},
}

var searchTextFields = map[string]bool{
	"targets": true, "literals": true, "exact_identifiers": true, "context": true,
	"previous_context": true, "from_us": true, "until_us": true, "as_of_us": true,
	"sequence_source": true, "sequence": true,
}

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

var searchStatusLabels = map[ops.RetrievalCompleteness]string{
	ops.RetrievalComplete:   "已读取",
	ops.RetrievalPartial:    "结果不完整",
	ops.RetrievalConflicted: "证据有冲突",
	ops.RetrievalUnknown:    "结果未知",
}

type searchReq struct {
	Text      string            `json:"text"`
	Selection scopeInput        `json:"selection"`
	Filters   map[string]string `json:"filters"`
	After     *string           `json:"after"`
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
		field, text = strings.TrimSpace(field), strings.TrimSpace(text)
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
		if val, ok := byField[string(k)]; ok {
			bindings = append(bindings, model.ConstraintBinding{Field: k, Value: val})
		}
	}
	return model.ConstraintState{Bindings: bindings}, nil
}

func parseUnsignedMicrosStr(raw string) (*int64, error) {
	if raw == "" {
		return nil, nil
	}
	if len(raw) > 20 || !isASCIIDecimal(raw) {
		return nil, errInvalidInput()
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return nil, errInvalidInput()
	}
	return &n, nil
}

func compileSearchTime(filters map[string]string, shape string) (string, []ops.SearchTemporalQualifier, error) {
	mode := firstNonEmpty(filters["temporal_mode"], "any")
	domain := filters["time_domain"]
	start, err := parseUnsignedMicrosStr(filters["from_us"])
	if err != nil {
		return "", nil, err
	}
	end, err := parseUnsignedMicrosStr(filters["until_us"])
	if err != nil {
		return "", nil, err
	}
	at, err := parseUnsignedMicrosStr(filters["as_of_us"])
	if err != nil {
		return "", nil, err
	}
	source, seqRaw := filters["sequence_source"], filters["sequence"]
	if source != "" || seqRaw != "" {
		if source == "" || seqRaw == "" || (domain != "" && domain != "source_sequence") ||
			start != nil || end != nil || at != nil || len(seqRaw) > 20 || !isASCIIDecimal(seqRaw) {
			return "", nil, errInvalidInput()
		}
		seq, err := strconv.ParseUint(seqRaw, 10, 64)
		if err != nil {
			return "", nil, errInvalidInput()
		}
		if _, err := model.ParseSourceObservationID(source); err != nil {
			return "", nil, errInvalidInput()
		}
		return "sequence", []ops.SearchTemporalQualifier{{
			Kind: "source_sequence_at_most", SourceRef: source, Sequence: &seq,
		}}, nil
	}
	if start == nil && end == nil && at == nil {
		if domain != "" {
			if shape != "timeline" && shape != "latest" && shape != "temporal_comparison" {
				return "", nil, errInvalidInput()
			}
			return mode, []ops.SearchTemporalQualifier{{Kind: "order_by", Domain: domain}}, nil
		}
		return mode, nil, nil
	}
	if domain == "" {
		domain = "event_time"
	}
	if (domain != "event_time" && domain != "validity_start") || shape == "temporal_comparison" {
		return "", nil, errInvalidInput()
	}
	measure, prefix := "event_time", "event_time"
	if domain == "validity_start" {
		measure, prefix = "validity", "validity_starts"
	}
	if at != nil {
		if start != nil || end != nil {
			return "", nil, errInvalidInput()
		}
		return "as_of", []ops.SearchTemporalQualifier{{Kind: measure + "_as_of", AtUS: at}}, nil
	}
	if start != nil && end != nil {
		if *start >= *end {
			return "", nil, errInvalidInput()
		}
		return "interval", []ops.SearchTemporalQualifier{{Kind: measure + "_interval", StartUS: start, EndUS: end}}, nil
	}
	if start != nil {
		return "after", []ops.SearchTemporalQualifier{{Kind: prefix + "_after", AtUS: start}}, nil
	}
	return "before", []ops.SearchTemporalQualifier{{Kind: prefix + "_before", AtUS: end}}, nil
}

func compileSearchRequest(req searchReq) (ops.HumanSearchRequest, error) {
	if err := req.Selection.validate(false); err != nil || req.Selection.Kind == "unassigned" {
		return ops.HumanSearchRequest{}, errInvalidInput()
	}
	filters := req.Filters
	if filters == nil {
		filters = map[string]string{}
	}
	for k, sv := range filters {
		allowedVals, isOpt := searchOptionAllowed[k]
		if (!isOpt && !searchTextFields[k]) || sv == "" || len(sv) > 8192 || (isOpt && !allowedVals[sv]) {
			return ops.HumanSearchRequest{}, errInvalidInput()
		}
	}
	if req.After != nil {
		a := *req.After
		if len(a) < 56 || len(a) > searchCursorBytes || len(a)%2 != 0 || !isLowerHex(a) {
			return ops.HumanSearchRequest{}, errInvalidInput()
		}
	}
	targets, err := splitSearchLines(filters["targets"])
	if err != nil {
		return ops.HumanSearchRequest{}, err
	}
	exactIDs, err := splitSearchLines(filters["exact_identifiers"])
	if err != nil {
		return ops.HumanSearchRequest{}, err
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
		return ops.HumanSearchRequest{}, err
	}

	text := strings.TrimSpace(req.Text)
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
		return ops.HumanSearchRequest{}, errInvalidInput()
	}

	shape := firstNonEmpty(filters["answer_shape"], "source_snippet")
	temporalMode, temporalQualifiers, err := compileSearchTime(filters, shape)
	if err != nil {
		return ops.HumanSearchRequest{}, err
	}
	countUnit := filters["count_unit"]
	if (shape == "count") != (countUnit != "") {
		return ops.HumanSearchRequest{}, errInvalidInput()
	}
	if shape == "temporal_comparison" &&
		(len(targets) != 2 || len(temporalQualifiers) != 1 || temporalQualifiers[0].Kind != "order_by") {
		return ops.HumanSearchRequest{}, errInvalidInput()
	}
	if filters["previous_context"] != "" && filters["context"] == "" {
		return ops.HumanSearchRequest{}, errInvalidInput()
	}

	var states *ops.SearchRecordStates
	if filters["publication"] != "" || filters["support"] != "" || filters["authority"] != "" || filters["context"] != "" {
		states = &ops.SearchRecordStates{}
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
				return ops.HumanSearchRequest{}, err
			}
			appCtx := &ops.ApplicabilityContextInput{Current: cur}
			if prev := filters["previous_context"]; prev != "" {
				pState, err := parseSearchContextState(prev)
				if err != nil {
					return ops.HumanSearchRequest{}, err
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
	facets := ops.HumanSearchFacets{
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

	return ops.HumanSearchRequest{
		Text:      combined,
		Selection: req.Selection.toOpsSelection(),
		Facets:    facets,
		Limit:     searchHitLimit,
		Paging:    &ops.HumanSearchPaging{Limit: searchPageSize, After: req.After},
	}, nil
}

type searchCitation struct {
	Object   string `json:"object"`
	Revision string `json:"revision"`
	Kind     string `json:"kind"`
}

type searchHit struct {
	CandidateID  string          `json:"candidate_id"`
	SourceRef    string          `json:"source_ref"`
	ObjectKind   string          `json:"object_kind"`
	CleanedBadge string          `json:"cleaned_badge,omitempty"`
	HasCandidate bool            `json:"has_candidate"`
	SnippetText  string          `json:"snippet_text,omitempty"`
	Citation     *searchCitation `json:"citation,omitempty"`
}

func (s *Server) handleSearch(ctx context.Context, raw []byte) (any, error) {
	reqBody, err := decodeStrictStruct[searchReq](raw)
	if err != nil {
		return nil, err
	}
	req, err := compileSearchRequest(reqBody)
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

	candsByID := make(map[string]ops.HumanSearchCandidate, len(page.Result.Candidates))
	for _, c := range page.Result.Candidates {
		candsByID[c.CandidateID] = c
	}
	type msgItem struct {
		Key   string `json:"key"`
		Label string `json:"label"`
	}
	messages := make([]msgItem, 0, len(page.Result.DegradedReasons))
	for _, key := range page.Result.DegradedReasons {
		messages = append(messages, msgItem{Key: key, Label: firstNonEmpty(searchWarnings[key], key)})
	}

	hits := make([]searchHit, 0, len(page.HitWindow))
	for _, h := range page.HitWindow {
		objKind := ""
		if h.ObjectKind != nil {
			objKind = *h.ObjectKind
		} else if h.RowVariant == ops.SearchVariantEvidenceSurface {
			objKind = "evidence_surface"
		}
		cand, hasCand := candsByID[h.CandidateID]
		cleanedBadge, snippetText := "", ""
		if hasCand {
			if h.RowVariant == ops.SearchVariantEvidenceSurface {
				snippetText = ParseHumanJSONL(cand.Text, true).Text
			} else {
				cleanedBadge, snippetText = CleanSearchHit(cand.Text)
			}
		}
		var cit *searchCitation
		if h.RowVariant == ops.SearchVariantEvidenceSurface {
			cit = &searchCitation{Object: h.SourceRef, Revision: h.SourceRef, Kind: "source_observation"}
		} else if h.ObjectKind != nil && isOpenableKind(*h.ObjectKind) {
			cit = &searchCitation{Object: h.SourceRef, Revision: h.CandidateID, Kind: *h.ObjectKind}
		}
		hits = append(hits, searchHit{
			CandidateID:  h.CandidateID,
			SourceRef:    h.SourceRef,
			ObjectKind:   objKind,
			CleanedBadge: cleanedBadge,
			HasCandidate: hasCand,
			SnippetText:  snippetText,
			Citation:     cit,
		})
	}

	var nextCur *string
	if page.HitPage != nil {
		nextCur = page.HitPage.NextCursor
	}
	return map[string]any{
		"status":              string(page.Result.Completeness),
		"status_label":        firstNonEmpty(searchStatusLabels[page.Result.Completeness], string(page.Result.Completeness)),
		"messages":            messages,
		"hits":                hits,
		"count":               len(hits),
		"frontier":            strconv.FormatUint(page.Result.AuthoritativeFrontier, 10),
		"projection_frontier": strconv.FormatUint(page.Result.ProjectionFrontier, 10),
		"next_cursor":         nextCur,
	}, nil
}
