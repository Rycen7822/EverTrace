"""Forget/Purge previews & actions and backup/verify/GC maintenance jobs."""

from .backend import BackendError, _valid_prefixed_id, _valid_uuid7, parse_frontier

_FORGET_TARGETS = {
    "atom": ("atom_id", "atom:"),
    "procedure": ("procedure_id", "proc:"),
    "core_membership": ("core_membership_id", "coremem:"),
}


def normalize_forget_target(value):
    if not isinstance(value, dict):
        raise BackendError("invalid_input")
    kind = value.get("kind")
    spec = _FORGET_TARGETS.get(kind)
    if spec is None or set(value) != {"kind", spec[0]}:
        raise BackendError("invalid_input")
    ident = value[spec[0]]
    if not _valid_prefixed_id(ident, spec[1]):
        raise BackendError("invalid_input")
    return {"kind": kind, spec[0]: ident}


async def read_forget_preview(backend, payload):
    if set(payload) != {"kind", "target"}:
        raise BackendError("invalid_input")
    target = normalize_forget_target(payload["target"])
    reply = await backend.forget_preview(target)
    return {
        "frontier": str(reply["frontier"]),
        "status": reply["status"],
        "preview": reply.get("preview"),
        "current_revision_ref": reply.get("current_revision_ref"),
        "core_membership_atom_retained": target["kind"] == "core_membership",
    }


async def submit_forget_object(backend, payload):
    if set(payload) != {"request_id", "frontier", "target", "expected_revision_ids", "expected_deletion_generation"}:
        raise BackendError("invalid_input")
    request_id = payload["request_id"]
    frontier = parse_frontier(payload["frontier"], positive=True)
    target = normalize_forget_target(payload["target"])
    revisions = payload["expected_revision_ids"]
    generation = payload["expected_deletion_generation"]
    if (
        not _valid_uuid7(request_id)
        or type(generation) is not int
        or generation <= 0
        or not isinstance(revisions, list)
        or not 1 <= len(revisions) <= 256
        or not all(_valid_uuid7(rev) for rev in revisions)
    ):
        raise BackendError("invalid_input")
    result = await backend.forget_object(request_id, frontier, target, revisions, generation)
    return {"request_id": request_id, **result}


async def submit_wake_memory(backend, payload):
    if set(payload) != {"request_id", "frontier", "target"}:
        raise BackendError("invalid_input")
    request_id = payload["request_id"]
    frontier = parse_frontier(payload["frontier"], positive=False)
    target = normalize_forget_target(payload["target"])
    if not _valid_uuid7(request_id) or target["kind"] not in ("atom", "procedure"):
        raise BackendError("invalid_input")
    result = await backend.wake_memory(request_id, frontier, target)
    return {"request_id": request_id, **result}


async def read_purge_preview(backend, payload):
    if set(payload) != {"kind", "repository_id", "repository_revision"}:
        raise BackendError("invalid_input")
    repo_id, rev = payload["repository_id"], payload["repository_revision"]
    if not _valid_prefixed_id(repo_id, "repo:") or type(rev) is not int or rev <= 0:
        raise BackendError("invalid_input")
    reply = await backend.repository_purge_preview(repo_id, rev)
    preview = reply.get("preview")
    permits_pending = bool(preview is not None and not preview.get("blockers"))
    return {
        "frontier": str(reply["frontier"]),
        "status": reply["status"],
        "preview": preview,
        "permits_pending": permits_pending,
        "current_revision_ref": reply.get("current_revision_ref"),
    }


async def submit_purge_repository(backend, payload):
    req_keys = {
        "request_id", "frontier", "repository_id", "repository_confirmation",
        "repository_revision", "expected_deletion_generation",
    }
    if set(payload) != req_keys:
        raise BackendError("invalid_input")
    request_id = payload["request_id"]
    frontier = parse_frontier(payload["frontier"], positive=True)
    repo_id = payload["repository_id"]
    confirm = payload["repository_confirmation"]
    rev = payload["repository_revision"]
    generation = payload["expected_deletion_generation"]
    if (
        not _valid_uuid7(request_id)
        or not _valid_prefixed_id(repo_id, "repo:")
        or confirm != repo_id
        or type(rev) is not int
        or rev <= 0
        or type(generation) is not int
        or generation <= 0
    ):
        raise BackendError("invalid_input")
    result = await backend.purge_repository(request_id, frontier, repo_id, confirm, rev, generation)
    return {"request_id": request_id, **result}


async def submit_maintenance_job(backend, payload):
    if not {"request_id", "frontier", "job_kind"}.issubset(set(payload)) or not set(payload).issubset(
        {"request_id", "frontier", "job_kind", "backup_job_id"}
    ):
        raise BackendError("invalid_input")
    request_id = payload["request_id"]
    frontier = parse_frontier(payload["frontier"], positive=True)
    job_kind = payload["job_kind"]
    backup_job_id = payload.get("backup_job_id")
    if (
        not _valid_uuid7(request_id)
        or job_kind not in ("create_backup", "verify_backup", "collect_garbage")
        or (job_kind == "verify_backup" and not _valid_uuid7(backup_job_id))
        or (job_kind != "verify_backup" and backup_job_id is not None)
    ):
        raise BackendError("invalid_input")
    result = await backend.maintenance_job(request_id, frontier, job_kind, backup_job_id)
    return {"request_id": request_id, "job_kind": job_kind, **result}
