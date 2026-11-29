"""Read-only usage/support evidence with separately gated current canonical metadata."""
import asyncio
import json

from . import BackendError
from .backend import valid_procedure_usage_cursor
from .content import _decode_cursor, read_record_detail

SUPPORT_DETAIL_KINDS = {"global_support_contract", "global_support_validation"}

USAGE_DETAIL_KINDS = {"procedure_usage_revision", "procedure_negative_evidence", "procedure_negative_review", "procedure_context_effect"}

_RETIREMENT_LABELS = {
    "suppressed_stale_before_delivery": "交付前失效：支持已变更，未交付。",
    "global_support_retired": "支持已变更，Need 已终止；交付与检索结果以各自的已存状态为准。",
}


async def read_recall_trace(backend, reference, revision, request_id=None, after=None):
    """Read existing Need-scoped facts, never due/claim/cue or a generated request log."""
    try:
        return await _read_recall_trace(backend, reference, revision, request_id, after)
    except TimeoutError as error:
        raise BackendError("resource_exhausted") from error


async def _read_recall_trace(backend, reference, revision, request_id, after):
    if request_id is not None and (not isinstance(request_id, str)
        or any(ord(char) < 32 or 127 <= ord(char) < 160 or 0xD800 <= ord(char) <= 0xDFFF for char in request_id)
        or not 0 < len(request_id.encode()) <= 512):
        raise BackendError("invalid_input")
    cursor = None
    if after is not None:
        cursor = _decode_cursor(after)
        keys = {"algorithm", "reference", "revision", "request_id", "frontier", "data_identity", "after"}
        if (not isinstance(cursor, dict) or set(cursor) != keys or cursor["algorithm"] != "recall-ledger-1"
            or cursor["reference"] != reference or cursor["revision"] != revision or cursor["request_id"] != request_id
            or type(cursor["after"]) is not int or not 0 < cursor["after"] < 2**64):
            raise BackendError("invalid_input")
    async with asyncio.timeout(2):
        metadata = await backend.read_record_window(reference, revision)
        if metadata["kind"] == "conflict":
            return metadata
        current = metadata["page"]
        state = current["state"]
        page = {"reference":reference, "revision":revision, "request_id":request_id, "frontier":state["frontier"],
                "state":current["content_state"], "events":[], "history_state":"unknown", "agent_seen":"unknown",
                "next_cursor":None, "previous_cursor":None}
        if page["state"] != "ready":
            return {"kind":"recall_trace", "page":page}
        if current["info"]["kind"] != "current_recall":
            raise BackendError("invalid_input")
        active_request = current["info"]["active_retrieval_request_id"]
        if current["selection"]["revision_ref"] != revision:
            return {"kind":"conflict"}
        through = current["selection"]["source_event_seq"]
        if type(through) is not int or not 0 < through <= state["frontier"]:
            raise BackendError("invalid_read_response")
        page["through"] = through
        if cursor is not None and (cursor["frontier"] != state["frontier"]
                                   or cursor["data_identity"] != state["data_identity"]):
            return {"kind":"conflict"}
        selected = {"stable_key":reference, "revision_ref":revision}
        result = await backend.read_batch([{"kind":"recall_ledger", "reference":selected,
            "after":cursor["after"] if cursor else None, "limit":32}], state["frontier"], state["data_identity"])
        if result["kind"] == "conflict":
            return result
        batch = result["page"]
        item, = batch["items"]
        if item["kind"] != "recall_ledger" or batch["state"] != state:
            raise BackendError("invalid_read_response")
        native = item["page"]
        if native["reference"] != selected:
            raise BackendError("invalid_read_response")
        page["state"] = native["content_state"]
        if page["state"] != "ready":
            return {"kind":"recall_trace", "page":page}
        events = native["records"]
        if not isinstance(events, list) or len(events) > 32:
            raise BackendError("invalid_read_response")
        last, matched = cursor["after"] if cursor else 0, False
        for event in events:
            seq = event.get("source_event_seq")
            if type(seq) is not int or not last < seq <= through:
                raise BackendError("invalid_read_response")
            last = seq
            if event.get("kind") not in ("need_recorded", "presentation_attempt", "retrieval_outcome"):
                raise BackendError("invalid_read_response")
            if event["kind"] == "need_recorded":
                occurred = event.get("occurred_at_us")
                reason = event.get("retirement_reason")
                if (type(occurred) is not int or not 0 <= occurred < 2**63
                    or reason is not None and (not isinstance(reason, str) or reason not in _RETIREMENT_LABELS)):
                    raise BackendError("invalid_read_response")
                if reason is not None:
                    event = {**event, "retirement_label": _RETIREMENT_LABELS[reason]}
            if event["kind"] == "retrieval_outcome":
                if event["outcome"]["request_id"] != active_request:
                    raise BackendError("invalid_read_response")
                if request_id is not None and active_request != request_id:
                    continue
                matched = True
            page["events"].append(event)
        next_scan = native["next_scan"]
        if next_scan is not None:
            minimum = max(last, cursor["after"] if cursor else 0)
            if type(next_scan) is not int or not minimum <= next_scan < through:
                raise BackendError("invalid_read_response")
            page["next_cursor"] = json.dumps({"algorithm":"recall-ledger-1", "reference":reference, "revision":revision,
                "request_id":request_id, "frontier":state["frontier"], "data_identity":state["data_identity"], "after":next_scan},
                separators=(",", ":"))
        if matched or request_id is None and events:
            page["history_state"] = "recorded"
        # The writer binds at most one retrieval request to this Need, never replacing it.
        # A matching current identity is not a historical event; leave it unknown until read.
        elif request_id is not None and active_request != request_id:
            page["history_state"] = "not_recorded"
        sealed = await backend.read_record_window(reference, revision,
            data_identity=state["data_identity"], selection=current["selection"])
        if sealed["kind"] == "conflict" or not _same_page(current, sealed["page"]):
            return {"kind":"conflict"}
        return {"kind":"recall_trace", "page":page}


def _same_page(before, after):
    return (before["state"]["data_identity"] == after["state"]["data_identity"]
        and all(before[key] == after[key] for key in ("metadata", "selection", "content_state", "info")))


async def read_procedure_usages(backend, revision, frontier, identity, after=None):
    query = {"kind": "procedure_usages", "procedure_revision_id": revision, "after": after, "limit": 8}
    result = await backend.read_batch([query], frontier, identity)
    if result["kind"] == "conflict":
        return None
    batch = result["page"]
    if (len(batch["items"]) != 1 or batch["items"][0]["kind"] != query["kind"]
        or batch["state"]["frontier"] != frontier or batch["state"]["data_identity"] != identity):
        raise BackendError("invalid_read_response")
    page = batch["items"][0]["page"]
    next_cursor = page["next_cursor"]
    if (page["procedure_revision_id"] != revision or len(page["records"]) > query["limit"]
        or (next_cursor is not None and not valid_procedure_usage_cursor(next_cursor))):
        raise BackendError("invalid_read_response")
    for record in page["records"]:
        record.update(_recorded_delivery(record["stage"]))
    return page


async def read_procedure_detail(backend, reference, frontier, revision, usage_after):
    result = await read_record_detail(backend, reference, frontier, revision, "procedure_revision")
    if not result.get("items"):
        return result
    item = result["items"][0]
    if item["semantic_detail"]["state"] not in ("ready", "too_large"):
        return result
    observed, identity = result["read_boundary"]
    if usage_after is not None and observed != frontier:
        return {"kind": "conflict"}
    usage = await read_procedure_usages(backend, revision, observed, identity, usage_after)
    # The page is fetched after the body; verify that the original selection is still readable.
    check = await backend.read_record_window(reference, revision, data_identity=identity)
    if check["kind"] == "conflict":
        return check
    page = check["page"]
    selected = page["selection"]
    if (page["content_state"] != "ready" or (page["state"]["frontier"], page["state"]["data_identity"]) != (observed, identity)
        or not selected or (selected["object_kind"], selected["object_ref"], selected["revision_ref"])
        != ("procedure_revision", item["object_ref"], revision)):
        return {"kind": "conflict"}
    result.update(frontier=observed, procedure_usage=usage, usage_continuing=usage_after is not None)
    return result


async def read_usage_detail(backend, reference, frontier, revision, object_kind):
    try:
        async with asyncio.timeout(2):
            return await _read_usage(backend, reference, frontier, revision, object_kind)
    except TimeoutError as error:
        raise BackendError("resource_exhausted") from error


async def _previous_usage(backend, value, frontier, identity, seals):
    revision = value["predecessor_revision_id"]
    if revision is None:
        return {"state": "first"}
    reference = value["procedure_usage_id"]
    reply = await backend.read_record_window(reference, revision, data_identity=identity)
    if reply["kind"] == "conflict":
        return None
    prior = reply["page"]
    if prior["content_state"] != "ready":
        return {"state": prior["content_state"]}
    detail = await read_record_detail(backend, reference, frontier, revision, "procedure_usage_revision", data_identity=identity)
    if detail["kind"] == "conflict":
        return None
    if not detail["items"]:
        return {"state": "missing"}
    item, = detail["items"]
    selected = item["semantic_detail"]
    if selected["state"] != "ready" or selected["content"] is None:
        return {"state": selected["state"]}
    old = selected["content"]["value"]
    if (old["procedure_usage_id"] != reference or old["usage_revision_id"] != revision
        or old["revision_generation"] + 1 != value["revision_generation"]
        or prior["selection"]["revision_ref"] != revision or prior["selection"]["object_ref"] != reference):
        raise BackendError("invalid_read_response")
    seals.append((reference, revision, prior))
    return {"state": "ready", "revision": revision, "stage": old["stage"], "generation": old["revision_generation"],
        "time": old["created_at_us"]}


_USAGE_STAGES = ("eligible", "routed", "returned", "claimed", "adopted", "stage_aligned", "action", "completion", "outcome")


def _recorded_delivery(stage):
    if stage not in _USAGE_STAGES:
        return {"routed": None, "exposed": None}
    position = _USAGE_STAGES.index(stage)
    return {"routed": position >= 1, "exposed": position >= 2}


async def _read_usage(backend, reference, frontier, revision, object_kind):
    # A review is one immutable event ID, not a logical object with a current revision.
    if object_kind == "procedure_negative_review" and revision is None:
        revision = reference
    reply = await backend.read_record_window(reference, revision)
    if reply["kind"] == "conflict":
        return reply
    origin = reply["page"]
    identity = origin["state"]["data_identity"]
    result = await read_record_detail(backend, reference, frontier, revision, object_kind, data_identity=identity)
    if result["kind"] == "conflict" or not result["items"]:
        return result
    item = result["items"][0]
    detail = item["semantic_detail"]
    if detail["state"] != "ready":
        return result
    content = detail["content"]
    value = content["value"]
    procedure_revision = value.get("procedure_revision_id")
    context = {"state": "not_checked", "recorded_revision": procedure_revision, "recorded_state": "missing"}
    seals = [(reference, revision, origin)]
    if object_kind == "procedure_usage_revision":
        previous = await _previous_usage(backend, value, frontier, identity, seals)
        if previous is None:
            return {"kind":"conflict"}
        content["previous_usage"] = previous
        content["recorded_delivery"] = _recorded_delivery(value["stage"])
    if object_kind == "procedure_negative_review":
        key = value["negative_evidence_id"]
        reply = await backend.read_record_window(key, key, data_identity=identity)
        if reply["kind"] == "conflict":
            return reply
        seals.append((key, key, reply["page"]))
        negative = await read_record_detail(backend, key, frontier, key, "procedure_negative_evidence", data_identity=identity)
        if negative["kind"] == "conflict":
            return negative
        if negative["items"]:
            parent = negative["items"][0]["semantic_detail"]
            if parent["state"] == "ready":
                procedure_revision = parent["content"]["value"]["procedure_revision_id"]
                context["recorded_revision"] = procedure_revision
    if procedure_revision:
        reply = await backend.read_record_window(procedure_revision, procedure_revision, data_identity=identity)
        if reply["kind"] == "conflict":
            return reply
        pinned = reply["page"]
        seals.append((procedure_revision, procedure_revision, pinned))
        context["recorded_state"] = pinned["content_state"]
        if pinned["content_state"] == "ready":
            selected = pinned["selection"]
            if (selected is None or selected["object_kind"] != "procedure_revision"
                or selected["revision_ref"] != procedure_revision):
                raise BackendError("invalid_read_response")
            procedure_id = selected["object_ref"]
            reply = await backend.read_record_window(procedure_id, None, data_identity=identity)
            if reply["kind"] == "conflict":
                return reply
            current = reply["page"]
            seals.append((procedure_id, None, current))
            context.update({"state":current["content_state"], "metadata":current["metadata"]})
    # Compare the exact pages used above; an unrelated append does not invalidate immutable facts.
    for key, selected_revision, before in seals:
        reply = await backend.read_record_window(key, selected_revision,
            data_identity=identity, selection=before["selection"])
        if reply["kind"] == "conflict" or not _same_page(before, reply["page"]):
            return {"kind":"conflict"}
        if before is origin:
            frontier = reply["page"]["state"]["frontier"]
    content["procedure_now"] = context
    if object_kind == "procedure_negative_evidence":
        content["current_review"] = item.get("lifecycle")
        review = await backend.web_negative_review_evidence(value["negative_evidence_id"], frontier)
        content["review_evidence"] = review
        if (backend.confirmation_channel is not None and context["recorded_state"] == "ready"
            and review and any(choice["decision"] == "request_revision" for choice in review["choices"])):
            content["negative_revision_frontier"] = frontier
    return result


async def read_support_detail(backend, reference, frontier, revision, object_kind):
    try:
        async with asyncio.timeout(2):
            return await _read_support(backend, reference, frontier, revision or reference, object_kind)
    except TimeoutError as error:
        raise BackendError("resource_exhausted") from error


async def _read_support(backend, reference, frontier, revision, object_kind):
    reply = await backend.read_record_window(reference, revision)
    if reply["kind"] == "conflict":
        return reply
    origin, seals = reply["page"], []
    identity = origin["state"]["data_identity"]
    result = await read_record_detail(backend, reference, frontier, revision, object_kind, data_identity=identity)
    if result["kind"] == "conflict" or not result["items"]:
        return result
    item = result["items"][0]
    detail = item["semantic_detail"]
    info = origin["info"] or {}
    if detail["state"] != "ready":
        if info.get("kind") == "global_support" and info.get("current") is not None:
            reply = await backend.read_record_window(reference, revision, data_identity=identity, selection=origin["selection"])
            if reply["kind"] == "conflict" or not _same_page(origin, reply["page"]):
                return {"kind":"conflict"}
            item["current_support_summary"] = {**info["current"], "validation_revision":info["current_validation"]}
        return result
    content, value = detail["content"], detail["content"]["value"]
    seals.append((reference, revision, origin))
    successor = value["successor_revision_or_membership_ref"] if object_kind == "global_support_contract" else value["successor_ref"]
    contract = value["support_contract_revision_id"] if object_kind == "global_support_contract" else value["support_contract_ref"]
    reply = await backend.read_record_window(successor, successor, data_identity=identity)
    if reply["kind"] == "conflict":
        return reply
    pinned = reply["page"]
    seals.append((successor, successor, pinned))
    current = {"state":pinned["content_state"], "recorded_revision":successor}
    if pinned["content_state"] == "ready":
        public = pinned["metadata"]["object_id"]
        reply = await backend.read_record_window(public, None, data_identity=identity)
        if reply["kind"] == "conflict":
            return reply
        now = reply["page"]
        seals.append((public, None, now))
        current.update({"state":now["content_state"], "metadata":now["metadata"]})
    if origin["content_state"] != "ready":
        return {"kind":"conflict"}
    if info.get("kind") != "global_support":
        raise BackendError("invalid_read_response")
    selected = info["current_validation"]
    event = {"state":"unavailable"}
    if selected == value.get("validation_revision_id") and selected is not None:
        event = {"state":"ready", "value":value}
    elif selected is not None:
        reply = await backend.read_record_window(selected, selected, data_identity=identity)
        if reply["kind"] == "conflict":
            return reply
        target = reply["page"]
        seals.append((selected, selected, target))
        event = {"state":target["content_state"]}
        if target["content_state"] == "ready":
            reply = await read_record_detail(backend, selected, frontier, selected,
                "global_support_validation", data_identity=identity)
            if reply["kind"] == "conflict" or not reply["items"]:
                return {"kind":"conflict"}
            selected_detail = reply["items"][0]["semantic_detail"]
            if selected_detail["state"] != "ready":
                return {"kind":"conflict"}
            latest = selected_detail["content"]["value"]
            if latest["support_contract_ref"] != contract or latest["validation_revision_id"] != selected:
                raise BackendError("invalid_read_response")
            event["value"] = latest
    observed = max(result["read_boundary"][0], *(page["state"]["frontier"] for _, _, page in seals))
    actions = {}
    if object_kind == "global_support_validation" and event.get("value") == value:
        actions = await backend.web_support_actions(value["validation_revision_id"], observed)
    for key, selected_revision, before in seals:
        reply = await backend.read_record_window(key, selected_revision, data_identity=identity, selection=before["selection"])
        if reply["kind"] == "conflict" or not _same_page(before, reply["page"]):
            return {"kind":"conflict"}
        # Preserve immutable detail across unrelated appends, but not its old action coordinates.
        if reply["page"]["state"]["frontier"] != observed:
            actions = {}
    content.update({"asset_now":current, "contract_now":event})
    result.update({"frontier":observed, "support_actions":actions})
    return result
