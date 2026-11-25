"""Bounded field comparisons for proposals already selected by the Native review owner."""

from .backend import BackendError
from .content import read_record_detail


def _editable_fields(kind, draft):
    if kind == "atom":
        value = draft["value"]
        return (("规范正文", value["text"]), ("主体", value["subject"]),
                ("关系", value["predicate"]), ("对象", value["object"]))
    done = draft["done"]
    return (("标题", draft["title"]), ("摘要", draft["summary"]), ("步骤", draft["actions"]["stages"]),
            ("完成标准", done["success"]), ("中止条件", done["abort"]), ("验证方式", done["verify"]))


def draft_changes(kind, before, after):
    old = dict(_editable_fields(kind, before))
    return [(label, old[label], value) for label, value in _editable_fields(kind, after) if old[label] != value]


async def read_proposal_anchor(backend, item, frontier):
    """Bind the exact proposal to a data identity and selection, not just a numeric frontier."""
    try:
        anchor = await backend.read_record_window(item["object_ref"], item["revision_ref"])
    except BackendError:
        return None
    if anchor["kind"] != "record_window":
        return None
    page = anchor["page"]
    selection = page["selection"]
    if (page["content_state"] != "ready" or page["state"]["frontier"] != frontier or selection is None
        or selection["object_kind"] != "revision_proposal_revision" or selection["object_ref"] != item["object_ref"]
        or selection["revision_ref"] != item["revision_ref"]):
        return None
    return page["state"]["data_identity"], selection


async def read_base_comparison(backend, item, frontier):
    review = item.get("proposal_review") if item is not None else None
    if not review:
        return None
    proposal = review["proposal"]
    payload = proposal["payload"]
    kind, revision = payload["kind"], proposal.get("base_revision_id")
    if not revision or kind not in ("atom", "procedure") or not (candidate := payload["value"].get("draft")):
        return None
    unavailable = {"state": "unavailable"}
    if review.get("reauthorization") or (anchor := await read_proposal_anchor(backend, item, frontier)) is None:
        return unavailable
    identity, _ = anchor
    try:
        base = await read_record_detail(backend, revision, frontier, revision, f"{kind}_revision", data_identity=identity)
    except BackendError:
        return unavailable
    if base.get("read_boundary") != (frontier, identity) or not base.get("items"):
        return unavailable
    detail = base["items"][0]["semantic_detail"]
    if detail["state"] == "too_large":
        return {"state": "too_large"}
    if detail["state"] != "ready" or detail["content"] is None or detail["content"]["kind"] != kind:
        return unavailable
    if await read_proposal_anchor(backend, item, frontier) != anchor:
        return unavailable
    record = detail["content"]["value"]
    before = record if kind == "atom" else record["draft"]
    return {"state": "ready", "changes": draft_changes(kind, before, candidate)}
