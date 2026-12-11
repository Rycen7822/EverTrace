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
from .sources import _human_size

_STATE_LABELS = {
    "checked": "正常",
    "unavailable": "暂不可用",
    "inconsistent": "存在异常",
    "not_checked": "未抽检",
    "not_run": "未运行",
    "disabled": "未启用",
    "exhausted": "配额已满",
    "historical": "历史累计",
}

_STATE_TONES = {
    "checked": "ok",
    "inconsistent": "danger",
    "exhausted": "warn",
    "unavailable": "warn",
}

_HOST_STATUS_LABELS = {
    "not_run": "尚未运行检查",
    "running": "正在检测",
    "unavailable": "暂不可用",
    "budget_exceeded": "超出检查预算",
    "evidence_missing": "未观测到完整回执",
    "timed_out": "检测超时",
    "identity_changed": "客户端身份已变更",
    "interrupted": "检测已中断",
    "observed": "通信链路正常",
}

_TABLE_LABELS = {
    "journal": "事件日志（journal）",
    "objects": "记忆与对象（objects）",
    "relations": "关联关系（relations）",
    "search": "检索索引（search）",
}

_CHECK_LABELS = {
    "projection_checkpoints": "视图检查点",
    "fts_metadata": "全文索引状态",
    "journal_content": "事件日志内容抽检",
    "objects_rows": "已存储对象记录数",
    "relations_content": "关联关系内容抽检",
    "search_content": "检索索引内容抽检",
    "spool_metadata": "采集暂存目录状态",
    "cas_metadata": "正文归档目录状态",
    "spool_frames": "暂存队列帧抽检",
    "cas_content": "归档正文抽检",
    "jobs_queued": "当前排队任务（总计）",
    "jobs_queued_primary": "待处理主任务（导入/AI/维护）",
    "jobs_queued_normalization": "待整理底层消息格式",
    "jobs_leased": "当前执行中任务",
    "jobs_failed_history": "历史失败任务",
    "background_scheduler": "后台任务调度器",
    "backup_create_history": "历史成功备份次数",
    "backup_verify_history": "历史备份校验次数",
    "backup_content_current": "当前备份内容校验",
    "backup_manifest_sample": "最近备份快照水位",
    "backup_sample_declared_bytes": "最近备份声明大小",
    "purge_current": "项目清空记录数",
    "object_deletion_current": "记忆遗忘记录数",
    "native_history_cleanup": "底层历史清理",
    "llm_daily_calls": "今日大模型调用",
    "llm_daily_input_tokens": "今日输入 Token",
    "llm_daily_output_tokens": "今日输出 Token",
    "llm_daily_wall_time_us": "今日大模型耗时",
    "provider_connectivity": "模型服务连通性",
    "acceptance_a_f": "自动验收检查",
    "runtime_generation": "运行代次",
    "runtime_snapshot_version": "运行快照版本",
    "recovery_classifier_revision": "恢复分类器版本",
    "spool_high_watermark_bytes": "暂存队列高水位",
    "spool_low_watermark_bytes": "暂存队列低水位",
    "spool_max_main_files": "暂存主文件上限",
}


def _fmt_duration_us(us):
    secs = max(0, int(us)) / 1_000_000
    if secs < 60:
        return f"{secs:.1f} 秒"
    if secs < 3600:
        return f"{secs / 60:.1f} 分钟"
    return f"{secs / 3600:.2f} 小时"


def _fmt_compact_int(value):
    num = max(0, int(value))
    if num >= 1_000_000:
        return f"{num / 1_000_000:.2f}M"
    if num >= 10_000:
        return f"{num / 1_000:.1f}K"
    return f"{num:,}"


_UNLIMITED_COUNT = 4_294_967_295


def _is_unlimited_limit(name, value):
    if value is None:
        return False
    threshold = _UNLIMITED_COUNT * 1_000_000 if name.endswith("_us") else _UNLIMITED_COUNT
    return int(value) >= threshold


def _fmt_metric_value(name, value):
    if value is None:
        return None
    if name.endswith("_us"):
        return _fmt_duration_us(value)
    if name.endswith("_bytes"):
        return _human_size(max(0, int(value)))
    return f"{int(value):,}"


def _usage_pct(check):
    if (
        not check
        or check.get("count") is None
        or not check.get("limit")
        or _is_unlimited_limit(check["name"], check.get("limit"))
    ):
        return None
    return min(100, round(max(0, int(check["count"])) * 100 / int(check["limit"])))


def _build_overview_metrics(checks, registered_hosts, repositories, diagnostics):
    by_name = {c["name"]: c for c in checks}
    calls = by_name.get("llm_daily_calls")
    wall = by_name.get("llm_daily_wall_time_us")
    in_tok = by_name.get("llm_daily_input_tokens")
    out_tok = by_name.get("llm_daily_output_tokens")
    queued = by_name.get("jobs_queued")
    queued_primary = by_name.get("jobs_queued_primary")
    queued_norm = by_name.get("jobs_queued_normalization")
    leased = by_name.get("jobs_leased")
    failed = by_name.get("jobs_failed_history")
    scheduler = by_name.get("background_scheduler")
    backups = by_name.get("backup_create_history")
    backup_bytes = by_name.get("backup_sample_declared_bytes")
    objects_rows = by_name.get("objects_rows")

    scheduler_paused = bool(scheduler and scheduler.get("state") == "disabled")
    primary_count = (
        queued_primary.get("count")
        if queued_primary is not None
        else (queued.get("count") if queued is not None else None)
    )
    norm_count = queued_norm.get("count") if queued_norm is not None else 0
    leased_count = 0 if scheduler_paused else (leased.get("count") if leased is not None else 0)
    active_tab_jobs = 0 if scheduler_paused else ((primary_count or 0) + (leased_count or 0))

    connected_hosts = [h for h in registered_hosts if h.get("wiring_verified")]
    connected_names = [
        h.get("label", h.get("host_id", "")).split("(", 1)[0].split("（", 1)[0].strip()
        for h in connected_hosts
    ]
    raw_host = diagnostics.get("host")
    host_diag = None
    if isinstance(raw_host, dict):
        status = raw_host.get("status", "not_run")
        host_diag = {
            "status": status,
            "status_label": _HOST_STATUS_LABELS.get(status, status),
            "is_ok": status == "observed",
            "native_ok": bool(raw_host.get("native_delivery_observed")),
            "mcp_ok": bool(raw_host.get("mcp_claim_consumed")),
            "capture_ok": raw_host.get("capture_receipt_observed"),
            "simulated_local_smoke": bool(raw_host.get("simulated_local_smoke")),
        }

    in_count = in_tok.get("count") if in_tok else None
    out_count = out_tok.get("count") if out_tok else None
    token_summary = None
    if (in_count or 0) > 0 or (out_count or 0) > 0:
        token_summary = f"输入 {_fmt_compact_int(in_count or 0)} · 输出 {_fmt_compact_int(out_count or 0)} Token"

    return {
        "llm_state": calls.get("state") if calls else "unavailable",
        "llm_state_label": _STATE_LABELS.get(calls.get("state"), "未知") if calls else "未知",
        "llm_calls_count": calls.get("count_label") if calls else None,
        "llm_calls_limit": calls.get("limit_label") if calls else None,
        "llm_calls_unlimited": bool(calls and calls.get("limit_unlimited")),
        "llm_calls_pct": _usage_pct(calls),
        "llm_wall_count": wall.get("count_label") if wall else None,
        "llm_wall_limit": None if (wall and wall.get("limit_unlimited")) else (wall.get("limit_label") if wall else None),
        "llm_tokens_summary": token_summary,
        "scheduler_paused": scheduler_paused,
        "jobs_leased": leased_count,
        "jobs_primary": primary_count,
        "jobs_primary_label": _fmt_metric_value("jobs_queued_primary", primary_count),
        "jobs_norm": norm_count,
        "jobs_norm_label": _fmt_metric_value("jobs_queued_normalization", norm_count),
        "jobs_leased_label": _fmt_metric_value("jobs_leased", leased_count),
        "active_tab_jobs": active_tab_jobs,
        "jobs_failed": failed.get("count") if failed else None,
        "jobs_failed_label": failed.get("count_label") if failed else None,
        "backup_count": backups.get("count") if backups else None,
        "backup_size_label": backup_bytes.get("count_label") if backup_bytes else None,
        "objects_count_label": objects_rows.get("count_label") if objects_rows else None,
        "connected_host_count": len(connected_hosts),
        "total_host_count": len(registered_hosts),
        "connected_host_names": connected_names,
        "repo_count": len(repositories),
        "host_diagnostic": host_diag,
    }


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
    registered_hosts = [
        {
            **host,
            "display_label": host.get("label", host.get("host_id", "")).replace("受管接入", "自动集成"),
        }
        for host in diag_reply["registered_hosts"]
    ]
    if repo_overview is None:
        repo_overview = {"frontier": diag_reply["frontier"], "items": [], "next_cursor": None}
    checks = []
    for check in diagnostics["checks"]:
        unlimited = _is_unlimited_limit(check["name"], check.get("limit"))
        checks.append(
            {
                **check,
                "display_name": _CHECK_LABELS.get(check["name"], check["name"]),
                "state_label": (
                    "已暂停（仅浏览）"
                    if check["name"] == "background_scheduler" and check["state"] == "disabled"
                    else _STATE_LABELS.get(check["state"], check["state"])
                ),
                "state_tone": (
                    "warn"
                    if check["name"] == "background_scheduler" and check["state"] == "disabled"
                    else _STATE_TONES.get(check["state"], "neutral")
                ),
                "count_label": _fmt_metric_value(check["name"], check.get("count")),
                "limit_label": "无限制" if unlimited else _fmt_metric_value(check["name"], check.get("limit")),
                "limit_unlimited": unlimited,
                "remaining_label": (
                    None
                    if unlimited or check["limit"] is None or check["count"] is None
                    else _fmt_metric_value(check["name"], max(0, check["limit"] - check["count"]))
                ),
            }
        )
    repositories = []
    for repo in repo_overview["items"]:
        wts = repo.get("worktrees") or []
        label_counts = {}
        for wt in wts:
            lbl = wt.get("label") or wt["worktree_id"]
            label_counts[lbl] = label_counts.get(lbl, 0) + 1
        presented_wts = []
        for wt in wts:
            raw_label = wt.get("label")
            wt_tail = wt["worktree_id"].rsplit("-", 1)[-1][-8:]
            if raw_label and label_counts.get(raw_label, 0) > 1:
                display = f"{raw_label} ({wt_tail})"
            else:
                display = raw_label or f"wt:{wt_tail}"
            presented_wts.append({**wt, "display_label": display})
        repositories.append({**repo, "worktrees": presented_wts})
    tables = [
        {"name": name, "display_name": _TABLE_LABELS.get(name, name), **table}
        for name, table in zip(("journal", "objects", "relations", "search"), diagnostics["tables"])
    ]
    metrics = _build_overview_metrics(checks, registered_hosts, repositories, diagnostics)
    frontier = str(max(int(diag_reply["frontier"]), int(repo_overview["frontier"])))
    html = templates.get_template("system_overview.html").render(
        frontier=frontier,
        diagnostics=diagnostics,
        metrics=metrics,
        tables=tables,
        checks=checks,
        registered_hosts=registered_hosts,
        repositories=repositories,
        config_doc=config_doc,
    )
    return {
        "html": html,
        "frontier": frontier,
        "config_hash": diagnostics["config_hash"],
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
    status = diagnostic.get("status", "")
    return {
        "host_id": host_id,
        "diagnostic": diagnostic,
        "status_label": _HOST_STATUS_LABELS.get(status, status),
        "paid_provider_authorized": False,
    }
