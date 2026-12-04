"""System diagnostics, session/repository admission, and registered host check controllers."""

from .backend import (
    REGISTERED_HOST_IDS,
    BackendError,
    _valid_prefixed_id,
    _valid_uuid7,
    _valid_wire_ref,
    parse_frontier,
)

_STATE_LABELS = {
    "checked": "已核验",
    "unavailable": "暂不可用",
    "inconsistent": "不一致",
    "not_checked": "未检查",
    "not_run": "未运行",
    "disabled": "已禁用",
    "exhausted": "配额已满",
    "historical": "历史统计",
}


async def read_system_overview(backend, templates):
    diag_reply = await backend.diagnostics()
    diagnostics = diag_reply["diagnostics"]
    registered_hosts = diag_reply["registered_hosts"]
    try:
        repo_overview = await backend.repository_access_overview(limit=64)
    except BackendError:
        repo_overview = {"frontier": diag_reply["frontier"], "items": [], "next_cursor": None}
    try:
        config_doc = await backend.config_read()
    except BackendError:
        config_doc = None
    checks = [
        {
            **check,
            "state_label": _STATE_LABELS.get(check["state"], check["state"]),
            "remaining": (
                max(0, check["limit"] - check["count"])
                if check["limit"] is not None and check["count"] is not None
                else None
            ),
        }
        for check in diagnostics["checks"]
    ]
    tables = [
        {"name": name, **table}
        for name, table in zip(("journal", "objects", "relations", "search"), diagnostics["tables"])
    ]
    frontier = str(max(int(diag_reply["frontier"]), int(repo_overview["frontier"])))
    html = templates.get_template("system_overview.html").render(
        frontier=frontier,
        diagnostics=diagnostics,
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
