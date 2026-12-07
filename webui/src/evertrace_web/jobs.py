"""On-demand Jobs read model over bounded native facts; no scheduler, cache or System snapshot."""

import json
import time

from .backend import BackendError, _decode


_JOB_STATES = {
    "queued": ("排队中", "warn"),
    "leased": ("执行中", "active"),
    "succeeded": ("已完成", "ok"),
    "failed": ("失败", "danger"),
}


def present_job_status(job, now_us=0):
    state = job.get("state", "")
    lease_until = job.get("lease_until_us")
    lease_expired = state == "leased" and now_us > 0 and lease_until is not None and lease_until <= now_us
    if lease_expired:
        return {
            "lease_expired": True,
            "state_label": "租约已过期",
            "detail_state_label": "租约已过期（等待后台调度恢复）",
            "state_tone": "warn",
        }
    label, tone = _JOB_STATES.get(state, (state, "muted"))
    return {
        "lease_expired": False,
        "state_label": label,
        "detail_state_label": label,
        "state_tone": tone,
    }


async def read_jobs(backend, templates, after=None, expected_frontier=None):
    query = {"expected_frontier": expected_frontier}
    if after is not None:
        try:
            cursor = _decode(after.encode("utf-8"))
        except (AttributeError, BackendError) as error:
            raise BackendError("invalid_input") from error
        if not isinstance(cursor, dict) or set(cursor) != {"frontier", "data_identity", "after"} or cursor["after"] is None:
            raise BackendError("invalid_input")
        if expected_frontier is not None and expected_frontier != cursor["frontier"]:
            raise BackendError("invalid_input")
        query = {
            "expected_frontier": cursor["frontier"],
            "expected_data_identity": cursor["data_identity"],
            "after": cursor["after"],
        }
    result = await backend.jobs(query)
    if result["kind"] == "conflict":
        return {"conflict": True}
    page = result["page"]
    state = page["state"]
    next_cursor = None
    if page["next_cursor"] is not None:
        next_cursor = json.dumps({
            "frontier": state["frontier"], "data_identity": state["data_identity"], "after": page["next_cursor"],
        }, separators=(",", ":"))
    records = page["records"]
    return {
        "html": templates.get_template("jobs.html").render(
            jobs=records, now_us=int(time.time() * 1_000_000)
        ),
        "frontier": str(state["frontier"]),
        "next_cursor": next_cursor,
        "count": len(records),
        "total_count": page["record_count"],
        "degraded": False,
    }


async def read_job(backend, templates, job_id, minimum_frontier):
    if not isinstance(job_id, str):
        raise BackendError("invalid_input")
    reply = await backend.jobs({"job_id": job_id})
    if reply["kind"] == "conflict":
        return {"conflict": True}
    page = reply["page"]
    if page["state"]["frontier"] < minimum_frontier:
        return {"conflict": True}
    rows = page["records"]
    if len(rows) != page["record_count"] or len(rows) > 1 or page["next_cursor"] is not None:
        raise BackendError("invalid_read_response")
    job = rows[0] if rows else None
    selection = None
    if job is not None:
        if job["job_id"] != job_id:
            raise BackendError("invalid_read_response")
        key = f"runtime:job:{job_id}"
        selection = {"key": key, "revision": None, "object": key, "kind": "job", "surface": "system"}
    return {
        "html": templates.get_template("job_detail.html").render(
            job=job, result=page.get("result"), now_us=int(time.time() * 1_000_000)
        ),
        "selection": selection,
    }
