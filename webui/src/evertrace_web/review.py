"""Bounded detail reads for proposals already selected by the Native review owner."""

import asyncio

from .backend import BackendError
from .content import read_record_detail
from .usage import read_procedure_usages


def _review_fields(kind, draft):
    if kind == "atom":
        value = draft["value"]
        return (
            ("规范正文", value["text"]), ("主体", value["subject"]),
            ("关系", value["predicate"]), ("对象", value["object"]),
            ("结构化限定", value["qualifiers"]), ("关键修订引用", value["critical_revision_refs"]),
            ("类型", draft["kind"]), ("认识状态", draft["epistemic_status"]), ("范围", draft["scope"]),
            ("适用条件", draft["applicability_expr"]), ("有效期", draft["validity_interval"]),
            ("未来提示生命周期条件", draft.get("future_cue_lifecycle_exprs")),
            ("记录的来源属性", draft["provenance"]), ("来源观察", draft["source_observation_refs"]),
            ("证据引用", draft["evidence_refs"]), ("替代的修订", draft["supersedes_revision_refs"]),
            ("支持修订", draft["supports_revision_refs"]), ("矛盾修订", draft["contradicts_revision_refs"]),
        )
    actions, done = draft["actions"], draft["done"]
    return (
        ("标题", draft["title"]), ("摘要", draft["summary"]), ("类型", draft["kind"]),
        ("范围", draft["scope"]), ("适用描述", draft["when"]), ("条件 IR 版本", draft["condition_ir_version"]),
        ("适用条件", draft["applicability_expr"]), ("回避条件", draft["avoid_expr"]),
        ("完成条件", draft["completion_expr"]), ("步骤", actions["stages"]), ("分支", actions["branches"]),
        ("应避免的做法", actions["avoid"]), ("步骤对齐", draft.get("stage_alignment")),
        ("完成标准", done["success"]), ("中止条件", done["abort"]), ("验证方式", done["verify"]),
        ("注意事项", draft["pitfalls"]), ("证据引用", draft["evidence_refs"]), ("支持修订", draft["support_revision_refs"]),
    )


def draft_changes(kind, before, after):
    old = dict(_review_fields(kind, before))
    return [(label, old[label], value) for label, value in _review_fields(kind, after) if old[label] != value]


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


async def read_core_review_pair(backend, item, frontier, atom_refs):
    anchor = await read_proposal_anchor(backend, item, frontier)
    if anchor is None:
        return None
    identity, _ = anchor

    async def read_side(revision):
        try:
            return await read_record_detail(backend, revision, frontier, revision, "atom_revision", data_identity=identity)
        except BackendError:
            return {}

    sides = []
    for reply in await asyncio.gather(*(read_side(revision) for revision in atom_refs)):
        if reply.get("read_boundary") != (frontier, identity):
            return None
        detail = reply["items"][0]["semantic_detail"]
        if detail["state"] != "ready" or detail["content"] is None:
            return None
        sides.append(detail["content"])
    # Both reads must still belong to the selected proposal when the pair is returned.
    return sides if await read_proposal_anchor(backend, item, frontier) == anchor else None


async def read_base_comparison(backend, item, frontier, usage_after=None):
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
        comparison = {"state": "too_large"}
    elif detail["state"] == "ready" and detail["content"] is not None and detail["content"]["kind"] == kind:
        record = detail["content"]["value"]
        before = record if kind == "atom" else record["draft"]
        comparison = {"state": "ready", "changes": draft_changes(kind, before, candidate)}
    else:
        return unavailable
    if kind == "procedure":
        try:
            comparison["usage"] = await read_procedure_usages(backend, revision, frontier, identity, usage_after)
        except BackendError:
            comparison["usage"] = None
    return comparison if await read_proposal_anchor(backend, item, frontier) == anchor else unavailable
