"""Procedure probation/usage ledger and harm/negative evidence review reads (D3)."""
import asyncio

from . import BackendError
from .backend import _request_id, valid_procedure_usage_cursor
from .content import read_record_detail
from .sources import read_source_links

USAGE_DETAIL_KINDS = {"procedure_negative_evidence", "procedure_negative_review"}
_USAGE_STAGES = (
    "eligible", "routed", "returned", "claimed", "adopted",
    "stage_aligned", "action", "completion", "outcome",
)
_MAX_NEGATIVES = 16


def _recorded_delivery(stage):
    if stage not in _USAGE_STAGES:
        return {"routed": None, "exposed": None}
    position = _USAGE_STAGES.index(stage)
    return {"routed": position >= 1, "exposed": position >= 2}


async def read_procedure_usages(backend, revision, frontier, identity, after=None):
    query = {"kind": "procedure_usages", "procedure_revision_id": revision, "after": after, "limit": 8}
    result = await backend.read_batch([query], frontier, identity)
    if result["kind"] == "conflict":
        return None
    batch = result["page"]
    if (
        len(batch["items"]) != 1
        or batch["items"][0]["kind"] != query["kind"]
        or batch["state"]["frontier"] != frontier
        or batch["state"]["data_identity"] != identity
    ):
        raise BackendError("invalid_read_response")
    page = batch["items"][0]["page"]
    next_cursor = page["next_cursor"]
    if (
        page["procedure_revision_id"] != revision
        or len(page["records"]) > query["limit"]
        or (next_cursor is not None and not valid_procedure_usage_cursor(next_cursor))
    ):
        raise BackendError("invalid_read_response")
    for record in page["records"]:
        record.update(_recorded_delivery(record["stage"]))
    return page


async def _load_negative_entry(backend, row, frontier, identity):
    neg_rev = row["revision_ref"]
    try:
        detail = await read_record_detail(
            backend, row["stable_key"], frontier, neg_rev, "procedure_negative_evidence", data_identity=identity,
        )
    except BackendError:
        return None
    if detail.get("kind") != "detail" or not detail.get("items"):
        return None
    item = detail["items"][0]
    sem = item.get("semantic_detail") or {}
    if sem.get("state") != "ready" or not sem.get("content"):
        return None
    value = sem["content"]["value"]
    try:
        review = await backend.web_negative_review_evidence(value["negative_evidence_id"], frontier)
    except BackendError:
        review = None
    requests = (
        {choice["decision"]: _request_id() for choice in review["choices"]}
        if backend.confirmation_available and review and review.get("choices")
        else {}
    )
    return {
        "evidence_id": value["negative_evidence_id"],
        "revision_ref": neg_rev or value["negative_evidence_id"],
        "level": value.get("level"),
        "observed_effect": value.get("observed_effect"),
        "expected_effect": value.get("expected_effect"),
        "attribution_basis": value.get("attribution_basis"),
        "confounders": value.get("confounders") or [],
        "local_context": value.get("local_context"),
        "current_review": item.get("lifecycle"),
        "review_evidence": review,
        "frontier": str(frontier),
        "requests": requests,
    }


async def _read_procedure_negatives(backend, stable_key, revision, frontier, identity):
    try:
        links = await read_source_links(backend, stable_key, frontier, revision, limit=32, data_identity=identity)
    except BackendError:
        return []
    if links.get("kind") != "source_links" or links.get("status") != "ready":
        return []
    neg_rows = [row for row in links["items"] if row["object_kind"] == "procedure_negative_evidence"][:_MAX_NEGATIVES]
    if not neg_rows:
        return []
    loaded = await asyncio.gather(*(_load_negative_entry(backend, row, frontier, identity) for row in neg_rows))
    return [entry for entry in loaded if entry is not None]


async def read_procedure_detail(backend, reference, frontier, revision, usage_after=None):
    result = await read_record_detail(backend, reference, frontier, revision, "procedure_revision")
    if result.get("kind") != "detail" or not result.get("items"):
        return result
    item = result["items"][0]
    if item["semantic_detail"]["state"] not in ("ready", "too_large"):
        return result
    observed, identity = result["read_boundary"]
    if usage_after is not None and observed != frontier:
        return {"kind": "conflict"}
    actual_revision = item["revision_ref"]

    async def safe_usages():
        try:
            return await read_procedure_usages(backend, actual_revision, observed, identity, usage_after)
        except BackendError:
            return None

    usage, negatives = await asyncio.gather(
        safe_usages(),
        _read_procedure_negatives(backend, item["stable_key"], actual_revision, observed, identity),
    )
    result.update(
        frontier=observed,
        procedure_usage=usage,
        procedure_negatives=negatives,
        usage_continuing=usage_after is not None,
    )
    return result


async def read_usage_detail(backend, reference, frontier, revision, object_kind):
    if object_kind == "procedure_negative_review" and revision is None:
        revision = reference
    result = await read_record_detail(backend, reference, frontier, revision, object_kind)
    if result.get("kind") != "detail" or not result.get("items"):
        return result
    item = result["items"][0]
    detail = item["semantic_detail"]
    if detail["state"] != "ready" or not detail.get("content"):
        return result
    content = detail["content"]
    value = content["value"]
    observed, _ = result["read_boundary"]
    if object_kind == "procedure_negative_evidence":
        content["current_review"] = item.get("lifecycle")
        try:
            review = await backend.web_negative_review_evidence(value["negative_evidence_id"], observed)
        except BackendError:
            review = None
        content["review_evidence"] = review
        if backend.confirmation_available and review and review.get("choices"):
            content["negative_review_frontier"] = str(observed)
    return result
