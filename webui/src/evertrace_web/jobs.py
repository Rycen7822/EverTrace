"""On-demand Jobs read model over bounded native facts; no scheduler, cache or System snapshot."""

import json

from .backend import BackendError, _decode


async def read_jobs(backend, after=None, expected_frontier=None):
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
        return result
    page = result["page"]
    state = page["state"]
    next_cursor = None
    if page["next_cursor"] is not None:
        next_cursor = json.dumps({
            "frontier": state["frontier"], "data_identity": state["data_identity"], "after": page["next_cursor"],
        }, separators=(",", ":"))
    return {
        "kind": "jobs", "records": page["records"], "frontier": state["frontier"],
        "total_count": page["record_count"], "next_cursor": next_cursor,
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
    return {"html": templates.get_template("job_detail.html").render(job=job, result=page.get("result")),
            "selection": selection}
