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


def review_item(result):
    """Build the Inbox detail from the authorized proposal, or its restricted metadata."""
    review = result["review"]
    summary = result["restricted_proposal"]
    if review is not None:
        proposal = review["proposal"]
        summary = {field: proposal[field] for field in (
            "proposal_id", "target_kind", "target_id", "base_revision_id", "operation", "source_cohort_refs", "eligibility", "status",
        )}
        summary["current_revision_id"] = proposal["proposal_revision_id"]
        summary["fingerprint"] = bytes(proposal["fingerprint"]).hex()
    if summary is None:
        return None
    return {
        "stable_key": result["stable_key"], "object_ref": summary["proposal_id"], "revision_ref": summary["current_revision_id"],
        "object_kind": "revision_proposal_revision", "category": "proposal",
        "proposal": summary, "proposal_review": review, "proposal_base": result["proposal_base"], "proposal_state": result["content_state"],
    }


def core_review_atom_refs(proposal):
    if proposal is None or proposal["payload"]["kind"] != "core_membership":
        return None
    change = proposal["payload"]["value"]
    if change["action"] == "replace":
        return change["current_atom_revision_id"], change["replacement_atom_revision_id"]
    if change["action"] in ("declare_conflict", "resolve_conflict"):
        return change["left_atom_revision_id"], change["right_atom_revision_id"]
    return None


async def read_proposal_anchor(backend, proposal, frontier):
    """Bind the exact proposal to a data identity and selection, not just a numeric frontier."""
    object_ref, revision_ref = proposal["proposal_id"], proposal["proposal_revision_id"]
    try:
        anchor = await backend.read_record_window(object_ref, revision_ref)
    except BackendError:
        return None
    if anchor["kind"] != "record_window":
        return None
    page = anchor["page"]
    selection = page["selection"]
    if (page["content_state"] != "ready" or page["state"]["frontier"] != frontier or selection is None
        or selection["object_kind"] != "revision_proposal_revision" or selection["object_ref"] != object_ref
        or selection["revision_ref"] != revision_ref):
        return None
    return page["state"]["data_identity"], selection


async def read_core_review_pair(backend, proposal, frontier, atom_refs):
    anchor = await read_proposal_anchor(backend, proposal, frontier)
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
    return sides if await read_proposal_anchor(backend, proposal, frontier) == anchor else None


async def read_base_comparison(backend, review, detail, frontier, usage_after=None):
    if review is None:
        return None
    proposal = review["proposal"]
    payload = proposal["payload"]
    kind, revision = payload["kind"], proposal.get("base_revision_id")
    if not revision or kind not in ("atom", "procedure") or not (candidate := payload["value"].get("draft")):
        return None
    unavailable = {"state": "unavailable"}
    # Native has already checked the proposal and its exact base on the same read.
    if review.get("reauthorization") or not detail or detail.get("revision_ref") != revision:
        return unavailable
    content = detail.get("content")
    if detail["state"] == "too_large":
        comparison = {"state": "too_large"}
    elif detail["state"] == "ready" and content and content["kind"] == kind:
        record = content["value"]
        before = record if kind == "atom" else record["draft"]
        comparison = {"state": "ready", "changes": draft_changes(kind, before, candidate)}
    else:
        return unavailable
    if kind == "atom":
        return comparison

    # Procedure usage is a separate read, unlike the base.
    anchor = await read_proposal_anchor(backend, proposal, frontier)
    if anchor is None:
        return unavailable
    identity, _ = anchor
    try:
        comparison["usage"] = await read_procedure_usages(backend, revision, frontier, identity, usage_after)
    except BackendError:
        comparison["usage"] = None
    return comparison if await read_proposal_anchor(backend, proposal, frontier) == anchor else unavailable
