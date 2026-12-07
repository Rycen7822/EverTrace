"""System diagnostics, session/repository admission, and registered host check controllers."""

import asyncio

from .backend import (
    REGISTERED_HOST_IDS,
    BackendError,
    _valid_prefixed_id,
    _valid_uuid7,
    _valid_wire_ref,
    parse_frontier,
)

_STATE_LABELS = {
    "checked": "正常",
    "unavailable": "暂不可用",
    "inconsistent": "不一致",
    "not_checked": "未检查",
    "not_run": "未运行",
    "disabled": "已禁用",
    "exhausted": "配额已满",
    "historical": "历史统计",
}

_TABLE_LABELS = {
    "journal": "事件日志（journal）",
    "objects": "记忆与对象（objects）",
    "relations": "关联关系（relations）",
    "search": "检索索引（search）",
}

_CHECK_LABELS = {
    "llm_daily_calls": "今日大模型调用次数",
    "llm_daily_input_tokens": "今日输入 Token",
    "llm_daily_output_tokens": "今日输出 Token",
    "llm_daily_wall_time_us": "今日大模型耗时",
    "jobs_failed_history": "历史失败任务数",
    "spool_high_watermark_bytes": "暂存队列高水位",
    "spool_frames": "暂存队列帧数",
    "projection_checkpoints": "视图检查点",
    "fts_metadata": "全文索引状态",
    "spool_metadata": "暂存队列状态",
    "cas_metadata": "正文归档库状态",
}


def _fmt_duration_us(us):
    secs = max(0, int(us)) / 1_000_000
    if secs < 60:
        return f"{secs:.1f} 秒"
    if secs < 3600:
        return f"{secs / 60:.1f} 分钟"
    return f"{secs / 3600:.2f} 小时"


def _fmt_bytes(num):
    val = float(max(0, int(num)))
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024 or unit == "GB":
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024
    return f"{val:.1f} GB"


def _fmt_metric_value(name, value):
    if value is None:
        return None
    if name.endswith("_us"):
        return _fmt_duration_us(value)
    if name.endswith("_bytes"):
        return _fmt_bytes(value)
    return f"{int(value):,}"


def _build_system_summary(checks):
    by_name = {c["name"]: c for c in checks}
    summary = []
    calls = by_name.get("llm_daily_calls")
    if calls and calls.get("count") is not None:
        lim = f" / {calls['limit']:,}" if calls.get("limit") is not None else ""
        summary.append(f"今日大模型调用：{calls['count']:,}{lim} 次")
    wall = by_name.get("llm_daily_wall_time_us")
    if wall and wall.get("count") is not None:
        lim = f" / {_fmt_duration_us(wall['limit'])}" if wall.get("limit") is not None else ""
        summary.append(f"今日模型耗时：{_fmt_duration_us(wall['count'])}{lim}")
    failed = by_name.get("jobs_failed_history")
    if failed and failed.get("count") is not None:
        summary.append(f"历史失败任务：{failed['count']:,} 次")
    return summary


async def read_system_overview(backend, templates):
    async def _safe_repos():
        try:
            return await backend.repository_access_overview(limit=64)
        except BackendError:
            return None

    async def _safe_config():
        try:
            return await backend.config_read()
        except BackendError:
            return None

    diag_reply, repo_overview, config_doc = await asyncio.gather(
        backend.diagnostics(), _safe_repos(), _safe_config()
    )
    diagnostics = diag_reply["diagnostics"]
    registered_hosts = diag_reply["registered_hosts"]
    if repo_overview is None:
        repo_overview = {"frontier": diag_reply["frontier"], "items": [], "next_cursor": None}
    checks = [
        {
            **check,
            "display_name": _CHECK_LABELS.get(check["name"], check["name"]),
            "state_label": _STATE_LABELS.get(check["state"], check["state"]),
            "count_label": _fmt_metric_value(check["name"], check.get("count")),
            "limit_label": _fmt_metric_value(check["name"], check.get("limit")),
            "remaining_label": (
                _fmt_metric_value(check["name"], max(0, check["limit"] - check["count"]))
                if check["limit"] is not None and check["count"] is not None
                else None
            ),
            "remaining": (
                max(0, check["limit"] - check["count"])
                if check["limit"] is not None and check["count"] is not None
                else None
            ),
        }
        for check in diagnostics["checks"]
    ]
    tables = [
        {"name": name, "display_name": _TABLE_LABELS.get(name, name), **table}
        for name, table in zip(("journal", "objects", "relations", "search"), diagnostics["tables"])
    ]
    summary_items = _build_system_summary(checks)
    frontier = str(max(int(diag_reply["frontier"]), int(repo_overview["frontier"])))
    html = templates.get_template("system_overview.html").render(
        frontier=frontier,
        diagnostics=diagnostics,
        summary_items=summary_items,
        tables=tables,
        checks=checks,
        registered_hosts=registered_hosts,
        repositories=repo_overview["items"],
        config_doc=config_doc,
    )
    return {
        "html": html,
        "frontier": frontier,
        "config_hash": diagnostics["config_hash"],
        "diagnostics": diagnostics,
        "registered_hosts": registered_hosts,
        "repositories": repo_overview["items"],
        "config_doc": config_doc,
    }


async def submit_session_import_admin(backend, payload):
    if set(payload) != {"request_id", "session_id", "action"}:
        raise BackendError("invalid_input")
    request_id, session_id, action = payload["request_id"], payload["session_id"], payload["action"]
    if not _valid_uuid7(request_id) or not _valid_wire_ref(session_id) or action not in ("queue_import", "revoke_access"):
        raise BackendError("invalid_input")
    result = await backend.session_import_admin(request_id, session_id, action)
    if isinstance(result, str):
        return {"status": result, "request_id": request_id, "session_id": session_id, "action": action}
    if isinstance(result, dict) and set(result) == {"partial"}:
        return {"status": "partial", **result["partial"], "request_id": request_id, "session_id": session_id, "action": action}
    raise BackendError("invalid_action_response")


async def submit_repository_access(backend, payload):
    allowed = {"request_id", "frontier", "repository_id", "repository_revision", "action", "worktree_id", "inventory_ref"}
    if not set(payload).issubset(allowed) or not {"request_id", "frontier", "repository_id", "repository_revision", "action"}.issubset(
        set(payload)
    ):
        raise BackendError("invalid_input")
    request_id = payload["request_id"]
    frontier = parse_frontier(payload["frontier"], positive=True)
    repo_id = payload["repository_id"]
    rev = payload["repository_revision"]
    action = payload["action"]
    worktree_id = payload.get("worktree_id")
    inventory_ref = payload.get("inventory_ref")
    if (
        not _valid_uuid7(request_id)
        or not _valid_prefixed_id(repo_id, "repo:")
        or type(rev) is not int
        or rev <= 0
        or action not in ("disable", "enable", "rescan")
    ):
        raise BackendError("invalid_input")
    if action == "disable" and (worktree_id is not None or inventory_ref is not None):
        raise BackendError("invalid_input")
    if action != "disable" and not _valid_prefixed_id(worktree_id, "wt:"):
        raise BackendError("invalid_input")
    if inventory_ref is not None and not _valid_uuid7(inventory_ref):
        raise BackendError("invalid_input")
    result = await backend.repository_access(request_id, frontier, repo_id, rev, action, worktree_id, inventory_ref)
    return {"request_id": request_id, **result}


async def submit_host_check(backend, payload):
    if set(payload) != {"host_id"}:
        raise BackendError("invalid_input")
    host_id = payload["host_id"]
    if not isinstance(host_id, str) or host_id not in REGISTERED_HOST_IDS:
        raise BackendError("invalid_input")
    diagnostic = await backend.run_registered_host_canary(host_id)
    return {
        "host_id": host_id,
        "diagnostic": diagnostic,
        "paid_provider_authorized": False,
    }
