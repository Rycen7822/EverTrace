"""Compile explicit form controls and present the Native search page. No retrieval here."""
from .backend import BackendError, normalize_scope, signed_microseconds
from .content import DETAIL_KINDS

PAGE_SIZE = 8
HIT_LIMIT = 32
CURSOR_BYTES = 80 * 1024

OPTIONS = {
    "object_kind": ("内容类型", {
        "evidence_surface": "L0 原始对话", "work_episode": "L1 工作片段", "semantic_digest": "L1 片段摘要",
        "atom_revision": "L2 长期记忆", "procedure_revision": "L2 已沉淀方法",
        "revision_proposal_revision": "L2 待确认提案", "core_membership": "L3 核心规则",
        "work_artifact": "关联产物",
    }),
    "answer_shape": ("结果形式", {
        "source_snippet": "命中片段", "entity_list": "条目列表", "count": "数量统计",
        "timeline": "时间线", "latest": "最新结果", "temporal_comparison": "双目标对比",
    }),
    "count_unit": ("计数单位", {"source_observation": "对话记录", "object_revision": "记忆条目"}),
    "source_boundary": ("来源角色", {
        "user": "用户", "assistant": "助手", "tool": "工具", "host": "客户端", "imported": "导入",
        "project_policy": "项目策略", "objective_evidence": "客观证据", "agent_inferred": "模型归纳",
    }),
    "statement_role": ("内容性质", {
        "observed_symptom": "遇到的问题", "desired_outcome": "期望结果", "hypothesis": "假设",
        "disputed_claim": "争议说法", "explicit_constraint": "明确约束", "other": "其他",
    }),
    "temporal_mode": ("版本范围", {"current": "仅当前版本", "any": "包含历史版本"}),
    "time_domain": ("时间依据", {
        "event_time": "发生时间", "source_sequence": "同对话内顺序", "validity_start": "生效时间", "supersession": "替换时间",
    }),
    "lifecycle_boundary": ("有效状态", {"active": "有效中", "terminal": "已结束"}),
    "capture_completeness": ("记录完整度", {"complete": "完整", "partial": "部分缺失", "opaque": "无法解析"}),
    "publication": ("方法状态", {
        "active_probationary": "试用中", "active_stable": "已稳定", "review_hold": "待复核",
        "suspended": "已停用", "rolled_back": "已回滚", "superseded": "已被替代",
    }),
    "support": ("验证状态", {
        "valid": "有效", "revalidation_pending": "待复验", "insufficient": "依据不足", "invalidated": "已失效",
    }),
    "authority": ("权威来源", {
        "user_explicit": "用户明确授权", "project_policy": "项目策略", "objective_evidence": "客观证据",
        "agent_inferred": "模型归纳", "imported_claim": "导入声明",
    }),
    "relation": ("关联关系", {
        "procedure_to_usage,usage_to_verified_result": "方法的使用与验证结果",
        "procedure_to_usage,usage_to_negative_evidence": "方法的使用与负面反馈",
        "atom_supports": "支持关系", "atom_contradicts": "冲突关系", "atom_supersedes": "替代关系",
    }),
}
DEFAULTS = {"answer_shape": "source_snippet", "temporal_mode": "any"}
CONTEXT_FIELD_HINTS = (
    ("task_kind", "任务类型"), ("phase_kind", "工作阶段"), ("toolchain", "工具链"),
    ("project_family", "项目类型"), ("agent_kind", "代理类型"), ("operation_kind", "操作类型"),
    ("artifact_kind", "产物类型"), ("environment_profile", "运行环境"), ("verifier_state", "验证状态"),
    ("failure_signature", "失败特征"), ("experiment_state", "实验状态"), ("revision_active", "是否当前有效"),
    ("phase", "阶段名"), ("worktree_lineage", "分支谱系"), ("artifact_version", "产物版本"),
)
CONTEXT_FIELDS = (
    "agent_kind", "task_kind", "project_family", "toolchain", "operation_kind", "phase_kind", "artifact_kind",
    "environment_profile", "revision_active", "verifier_state", "phase", "failure_signature", "worktree_lineage",
    "artifact_version", "experiment_state",
)
TEXT_FIELDS = {"targets", "literals", "exact_identifiers", "context", "previous_context", "from_us", "until_us", "as_of_us",
               "sequence_source", "sequence"}
ORDERING_SHAPES = {"timeline", "latest", "temporal_comparison"}


def _lines(value):
    items = [line.strip() for line in value.splitlines() if line.strip()]
    if len(items) > 32 or len(set(items)) != len(items) or any(len(item.encode()) > 512 for item in items):
        raise BackendError("invalid_input")
    return items


def _context(value):
    bindings = {}
    for line in _lines(value):
        field, sep, text = line.partition("=")
        field, text = field.strip(), text.strip()
        if not sep or field not in CONTEXT_FIELDS or field in bindings or not 0 < len(text.encode()) <= 256:
            raise BackendError("invalid_input")
        if field == "revision_active":
            if text not in ("true", "false"):
                raise BackendError("invalid_input")
            bindings[field] = {"kind": "boolean", "value": text == "true"}
        else:
            bindings[field] = {"kind": "text", "value": text}
    return {"bindings": [{"field": key, "value": bindings[key]} for key in CONTEXT_FIELDS if key in bindings]}


def _time(filters, shape):
    mode = filters.get("temporal_mode") or "any"
    domain = filters.get("time_domain")
    values = [signed_microseconds(filters.get(key)) for key in ("from_us", "until_us", "as_of_us")]
    start, end, at = values
    source, sequence = filters.get("sequence_source"), filters.get("sequence")
    if source or sequence:
        if (not source or not sequence or domain != "source_sequence" or any(value is not None for value in values)
            or not sequence.isascii() or not sequence.isdecimal() or len(sequence) > 20 or int(sequence) >= 2**64):
            raise BackendError("invalid_input")
        return "sequence", [{"kind": "source_sequence_at_most", "source_ref": source, "sequence": int(sequence)}]
    if all(value is None for value in values):
        if domain and shape not in ORDERING_SHAPES:
            raise BackendError("invalid_input")
        return mode, [{"kind": "order_by", "domain": domain}] if domain else []
    if (domain not in ("event_time", "validity_start") or shape == "temporal_comparison"
        or any(value is not None and value < 0 for value in values)):
        raise BackendError("invalid_input")
    measure = "event_time" if domain == "event_time" else "validity"
    prefix = "event_time" if measure == "event_time" else "validity_starts"
    if at is not None:
        if start is not None or end is not None:
            raise BackendError("invalid_input")
        return "as_of", [{"kind": f"{measure}_as_of", "at_us": at}]
    if start is not None and end is not None:
        if start >= end:
            raise BackendError("invalid_input")
        return "interval", [{"kind": f"{measure}_interval", "start_us": start, "end_us": end}]
    if start is not None:
        return "after", [{"kind": f"{prefix}_after", "at_us": start}]
    return "before", [{"kind": f"{prefix}_before", "at_us": end}]


def search_query(body):
    if set(body) != {"text", "selection", "filters", "after"}:
        raise BackendError("invalid_input")
    selection, text, filters, after = normalize_scope(body["selection"]), body["text"], body["filters"], body["after"]
    if (selection["kind"] == "unassigned" or not isinstance(text, str) or not isinstance(filters, dict)
        or set(filters) - OPTIONS.keys() - TEXT_FIELDS
        or any(not isinstance(value, str) or not value or len(value.encode()) > 8192 for value in filters.values())
        or any(key in OPTIONS and value not in OPTIONS[key][1] for key, value in filters.items())
        or after is not None and (not isinstance(after, str) or not 56 <= len(after) <= CURSOR_BYTES
            or len(after) % 2 or any(char not in "0123456789abcdef" for char in after))):
        raise BackendError("invalid_input")
    targets = _lines(filters.get("targets", ""))
    identifiers = list(dict.fromkeys(targets + _lines(filters.get("exact_identifiers", ""))))
    literals = _lines(filters.get("literals", ""))
    text = text.strip()
    # Native verifies that exact/condition literals really appear in the protected input.
    text = "\n".join(filter(None, [text, *(value for value in identifiers + literals if value not in text)]))
    if not text or len(text.encode()) > 8192 or len(identifiers) > 32:
        raise BackendError("invalid_input")
    shape = filters.get("answer_shape", "source_snippet")
    mode, qualifiers = _time(filters, shape)
    count = filters.get("count_unit")
    if (shape == "count") != (count is not None) or (shape == "temporal_comparison" and (
        len(targets) != 2 or not qualifiers or qualifiers[0]["kind"] != "order_by"
    )):
        raise BackendError("invalid_input")
    quantities = [{"kind": "result_limit", "limit": HIT_LIMIT}]
    if count:
        quantities.append({"kind": "distinct_count", "unit": count})
    states = {key: filters[key] for key in ("publication", "support", "authority") if key in filters}
    if "previous_context" in filters and "context" not in filters:
        raise BackendError("invalid_input")
    if context := filters.get("context"):
        applicability = {"current": _context(context)}
        if previous := filters.get("previous_context"):
            applicability["previous"] = _context(previous)
        states["applicability_context"] = applicability
    facets = {
        "parse_status": "complete", "target_anchors": targets, "exact_identifiers": identifiers,
        "condition_literals": literals, "relation_requirements": filters["relation"].split(",") if "relation" in filters else [],
        "polarity": "positive", "explicit_exclusions": [], "temporal_mode": mode, "temporal_qualifiers": qualifiers,
        "quantity_constraints": quantities, "scope_boundary": selection if len(selection) > 1 else None,
        "source_boundary": filters.get("source_boundary"), "answer_shape": shape,
        "statement_role": filters.get("statement_role", "unknown"), "lifecycle_boundary": filters.get("lifecycle_boundary", "any"),
    }
    for key in ("object_kind", "capture_completeness"):
        if key in filters:
            facets[key] = filters[key]
    if states:
        facets["record_states"] = states
    return {"text": text, "selection": selection, "facets": facets, "limit": HIT_LIMIT,
            "paging": {"limit": PAGE_SIZE, "after": after}}


WARNINGS = {
    "scope_unresolved": "无法确定所选范围，请重新选择。",
    "source_read_restricted": "所选范围或部分来源当前不可读。",
    "search_source_text_unavailable": "有来源记录，但原文尚不可检索。",
    "search_access_unavailable": "当前无法核对访问权限。",
    "search_applicability_context_incomplete": "适用性条件不足。",
    "search_relation_source_unavailable": "部分关系缺原件。",
    "search_projection_stale": "索引尚未追平。",
    "search_work_assignment_unproven": "部分工作归属尚未完成物理验证。",
    "fts_unavailable": "全文索引暂不可用。",
    "fts_deadline_exhausted": "全文检索到达时限，只显示已核对部分。",
    "search_deadline_exhausted": "本次搜索超时。",
    "search_cursor_budget_exhausted": "本次翻页预算已用完，请重新搜索。",
    "retrieval_budget_exhausted": "已到检索预算，只显示已核对的部分。",
    "latency_budget_exhausted": "已到响应时限，仅返回当前已确认结果。",
    "normative_resolution_incomplete": "部分约束规则尚未完成解析或归属核对。",
    "normative_candidate_budget_exhausted": "约束规则候选预算已用完。",
    "normative_channel_unavailable": "约束规则读取通道暂不可用。",
    "normative_deadline_exhausted": "约束规则解析到达时限。",
    "recall_source_channel_unavailable": "召回历史读取通道暂不可用。",
    "recall_source_deadline_exhausted": "召回历史检索到达时限。",
    "recall_source_budget_exhausted": "召回历史候选预算已用完。",
    "evidence_channel_budget_exhausted": "证据通道预算已用完。",
    "evidence_structured_unavailable": "结构化证据索引暂不可用。",
    "evidence_structured_deadline_exhausted": "结构化证据检索到达时限。",
    "target_anchor_channel_unavailable": "精确目标通道暂不可用。",
    "target_anchor_deadline_exhausted": "精确目标检索到达时限。",
    "temporal_operand_ambiguous": "时间条件存在歧义，未作猜测补全。",
    "query_polarity_unverified": "查询否定极性未通过校验，未采信否定约束。",
    "query_redacted": "查询词已被脱敏，无法按敏感词精确检索。",
    "protected_facet_unverifiable": "受保护筛选条件当前无法核验。",
    "source_retrieval_partial": "部分来源原文仅完成局部核对。",
    "count_domain_unverified": "无法证明完整计数范围。",
    "temporal_ordering_unverified": "无法可靠确定时间顺序。",
    "timeline_ordering_unavailable": "证据没有可比较的时间线。",
    "latest_ordering_unavailable": "证据不足以确定最新项。",
    "recorded_at_fallback": "顺序采用录入时间，不代表事件先后。",
    "project_policy_support_unavailable": "缺少项目规则的加载证明。",
    "source_snippet_truncated": "部分引文已截断。",
    "answer_pack_budget_exhausted": "命中较多，已优先展示最相关结果。",
}
STATUS = {"complete": "已读取", "partial": "结果不完整", "conflicted": "证据有冲突", "unknown": "结果未知"}
ORIGINS = {"exact": "精确匹配", "evidence_exact": "精确来源", "fts": "全文匹配", "evidence_fts": "全文匹配",
           "target_anchor": "指定目标", "typed_relation": "已记录关系", "normative": "约束", "named_exact_gap": "补查"}
ORDER = {"event_time": "事件时间", "source_sequence": "同来源序号", "validity": "有效期",
         "supersession": "修订替代", "recorded_at_fallback": "录入时间", "unknown": "未知"}


def _link(hit):
    kind, source, revision = hit["object_kind"], hit["source_ref"], hit["candidate_id"]
    if hit["row_variant"] == "evidence_surface":
        return {"object": source, "revision": source, "kind": "source_observation", "projection": None}
    if kind in DETAIL_KINDS:
        return {"object": source, "revision": revision, "kind": kind, "projection": None}
    return None


async def read_search(backend, templates, body):
    query = search_query(body)
    reply = await backend.search(query)
    if reply["kind"] == "conflict":
        return {"conflict": True}
    page = reply["page"]
    result, paging, view = page["result"], page.get("hit_page"), page["grounded_view"]
    if paging and paging["selection"] != query["selection"]:
        raise BackendError("invalid_read_response")
    candidates = {value["candidate_id"]: value for value in result["candidates"]}
    hits = page.get("hit_window", result["candidates"])
    citations = {value["candidate_id"]: _link(value) for value in (*candidates.values(), *hits)}
    status = result["completeness"]
    messages = [{"key": key, "label": WARNINGS.get(key, key)} for key in result["degraded_reasons"]]
    html = templates.get_template("search_results.html").render(
        hits=hits, candidates=candidates, citations=citations, messages=messages, view=view,
        types=OPTIONS["object_kind"][1], status=status, order=ORDER, origins=ORIGINS,
        projection=str(result["projection_frontier"]), authority=str(result["authoritative_frontier"]),
    )
    return {"html": html, "count": len(hits), "status": STATUS[status], "frontier": str(result["authoritative_frontier"]),
            "next_cursor": paging["next_cursor"] if paging else None}
