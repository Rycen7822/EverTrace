"""On-demand memory cards over Native selections and individually authorized stored fields."""

import asyncio
from collections import OrderedDict
import json
import re
import time

from .backend import BackendError, _decode

_FIELDS_CACHE_MAX = 512
_FIELDS_CACHE_TTL = 30.0
_FIELDS_CACHE = OrderedDict()
_CARD_CONCURRENCY = 6


def clear_fields_cache():
    _FIELDS_CACHE.clear()


def _fields_cache_key(backend, revision, boundary=None):
    ident = boundary.get("data_identity") if isinstance(boundary, dict) else None
    cfg = boundary.get("effective_config_hash") if isinstance(boundary, dict) else None
    epoch = getattr(backend, "cache_epoch", 0)
    if isinstance(ident, dict):
        return (
            id(backend),
            epoch,
            cfg,
            ident.get("database_device"),
            ident.get("database_inode"),
            ident.get("incarnation"),
            revision,
        )
    return (id(backend), epoch, cfg, None, None, None, revision)


_RE_PREVIEW_FENCE = re.compile(r"```[A-Za-z0-9_-]*")
_RE_PREVIEW_LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
_RE_PREVIEW_BOLD = re.compile(r"\*\*([^\n*]+?)\*\*")
_RE_PREVIEW_CODE = re.compile(r"`([^`\n]+?)`")


def _clean_preview_text(value):
    if not isinstance(value, str):
        return value
    text = _RE_PREVIEW_FENCE.sub("", value)
    text = _RE_PREVIEW_LINK.sub(r"\1", text)
    text = _RE_PREVIEW_BOLD.sub(r"\1", text)
    text = _RE_PREVIEW_CODE.sub(r"\1", text)
    return text.strip()


def _text(value, limit):
    if not isinstance(value, str):
        return None, False
    encoded = value.encode("utf-8")
    if len(encoded) <= limit:
        return value or None, False
    cut = encoded[:limit].decode("utf-8", "ignore").rstrip()
    return (f"{cut}…" if cut else None), True


def _preview(title, excerpt=None, origin="stored_value", truncated=False, badge=None, explicit_add=False):
    if isinstance(title, str):
        title = " ".join(_clean_preview_text(title).replace("；", ", ").replace(";", ", ").split())
    if isinstance(excerpt, str):
        excerpt = _clean_preview_text(excerpt)
    title, title_cut = _text(title, 512)
    excerpt, excerpt_cut = _text(excerpt, 1024)
    return {"state": "ready", "title": title, "excerpt": excerpt,
            "origin": origin if title or excerpt else "type_fallback",
            "truncated": truncated or title_cut or excerpt_cut, "badge": badge,
            "explicit_add": bool(explicit_add)}


def _unavailable(state):
    return {"state": state, "title": None, "excerpt": None, "origin": None, "truncated": False}


def _readable_label(label):
    if not isinstance(label, str):
        return None
    stripped = label.strip()
    if stripped and "_" in stripped and all(c.isascii() and (c.isalnum() or c in "_-") for c in stripped):
        return stripped.replace("_", " ")
    return stripped or None


def _body(kind, fields, truncated, episode_fields=None):
    if kind == "atom_revision":
        value = fields.get("value", {})
        return _preview(value.get("subject"), value.get("text"), truncated=truncated), fields.get("scope")
    if kind == "procedure_revision":
        draft = fields.get("draft", {})
        return _preview(
            draft.get("title"), draft.get("summary"), truncated=truncated, badge=draft.get("kind")
        ), draft.get("scope")
    if kind == "work_episode":
        phase = fields.get("phase_contract", {})
        loops = fields.get("open_loops", [])
        title = phase.get("phase_label") or phase.get("local_goal")
        excerpt_parts = []
        if phase.get("local_goal") and phase.get("local_goal") != title:
            excerpt_parts.append(phase["local_goal"])
        if loops:
            excerpt_parts.append("\n".join(loops))
        return _preview(title, "\n".join(excerpt_parts) or None, truncated=truncated), None
    if kind == "semantic_digest":
        application = fields.get("application", {})
        delta = next(
            (
                entry
                for key in (
                    "decision_delta",
                    "outcome_delta",
                    "failed_routes",
                    "open_loops",
                    "progress_delta",
                    "resolved_items",
                )
                for entry in application.get(key, [])
                if entry.get("value", "").strip()
            ),
            None,
        )
        origins = {"deterministic_only": "digest_deterministic", "llm_enriched": "digest_llm_enriched",
                   "rejected_invalid": "digest_rejected_generation"}
        origin = origins.get(fields.get("status"), "type_fallback")
        phase = (episode_fields or {}).get("phase_contract", {}) if isinstance(episode_fields, dict) else {}
        title = (
            phase.get("phase_label")
            or (_readable_label(delta.get("label")) if delta else None)
            or "摘要"
        )
        approach_first = next(
            (line.strip() for line in (application.get("approach") or "").splitlines() if line.strip()),
            None,
        )
        excerpt = (
            (application.get("key_insight") or "").strip()
            or (delta.get("value") if delta else None)
            or approach_first
            or phase.get("local_goal")
        )
        return _preview(title, excerpt, origin, truncated), None
    if kind == "revision_proposal_revision":
        payload = fields.get("payload", {})
        value = payload.get("value", {})
        draft = value.get("draft")
        if payload.get("kind") == "atom":
            if draft:
                atom = draft.get("value", {})
                explicit_add = "agent_claimed" in (draft.get("provenance") or ())
                return _preview(
                    atom.get("subject"), atom.get("text"), truncated=truncated,
                    badge=draft.get("kind"), explicit_add=explicit_add,
                ), draft.get("scope")
            if value.get("operation") == "deprecate":
                return _preview("弃用提案", value.get("reason"), truncated=truncated), None
            title = "拆分提案" if value.get("operation") == "split" else "提案参考"
            return _preview(title, origin="type_fallback", truncated=truncated), None
        if payload.get("kind") == "procedure":
            if draft:
                return _preview(
                    draft.get("title"), draft.get("summary"), truncated=truncated, badge=draft.get("kind")
                ), draft.get("scope")
            if value.get("operation") == "deprecate":
                return _preview("弃用方法提案", value.get("reason"), truncated=truncated), None
            return _preview("方法提案参考", origin="type_fallback", truncated=truncated), None
        if payload.get("kind") == "core_membership":
            title = "规则晋升提案" if value.get("action") == "create" else "规则冲突处理提案"
            return _preview(title, origin="type_fallback", truncated=truncated), None
        return _preview(value.get("summary"), truncated=truncated), None
    return _unavailable("unsupported"), None


def _scope(row, stored):
    if isinstance(stored, dict) and stored.get("kind") == "global":
        return "global"
    return " · ".join(row[key] for key in ("task_id", "repository_id", "worktree_id", "workstream_id") if row.get(key)) or None


async def read_cached_exact_fields(backend, revision, boundary=None):
    key = _fields_cache_key(backend, revision, boundary)
    now = time.monotonic()
    cached = _FIELDS_CACHE.get(key)
    if cached is not None:
        stored_at, page = cached
        if (now - stored_at) < _FIELDS_CACHE_TTL:
            _FIELDS_CACHE.move_to_end(key)
            return page
        _FIELDS_CACHE.pop(key, None)
    page = (await backend.read_exact(revision))["page"]
    if boundary is not None:
        if page["state"]["data_identity"] != boundary["data_identity"]:
            return None
        selected = page.get("selection")
        if selected is not None and (
            selected["revision_ref"] != revision or selected["source_event_seq"] > boundary["frontier"]
        ):
            return None
    if page.get("content_state") == "ready":
        _FIELDS_CACHE[key] = (now, page)
        if len(_FIELDS_CACHE) > _FIELDS_CACHE_MAX:
            _FIELDS_CACHE.popitem(last=False)
    return page


_fields = read_cached_exact_fields


def _metadata_card(row):
    return {**row, "stable_key": row["row_id"], "revision_ref": row["current_revision_id"],
            "object_ref": row.get("object_id") or row["row_id"], "proposal": None, "scope_ref": _scope(row, None)}


async def _card(backend, row, boundary):
    item = _metadata_card(row)
    if item["revision_ref"] is None:
        item["reading_preview"] = _unavailable("missing")
        return item
    page = await _fields(backend, item["revision_ref"], boundary)
    if page is None:
        return None
    selected = page.get("selection")
    if selected:
        if selected["object_kind"] != row["object_kind"]:
            raise BackendError("invalid_read_response")
        item["object_ref"] = selected["object_ref"]
    if page["content_state"] != "ready":
        item["reading_preview"] = _unavailable(page["content_state"])
        return item
    fields = page["fields"]
    kind = row["object_kind"]
    truncated = not page["fields_complete"]
    if kind == "core_membership":
        atom = await _fields(backend, fields["atom_revision_id"], boundary)
        if atom is None:
            return None
        if atom["content_state"] != "ready":
            item["reading_preview"] = _unavailable(atom["content_state"])
            return item
        if atom["selection"]["object_kind"] != "atom_revision":
            raise BackendError("invalid_read_response")
        preview, scope = _body("atom_revision", atom["fields"], truncated or not atom["fields_complete"])
    elif kind == "semantic_digest" and fields.get("episode_revision_id"):
        ep_fields = None
        try:
            ep_page = await _fields(backend, fields["episode_revision_id"], boundary)
            if ep_page and ep_page.get("content_state") == "ready":
                ep_fields = ep_page.get("fields")
        except BackendError:
            ep_fields = None
        preview, scope = _body(kind, fields, truncated, episode_fields=ep_fields)
    else:
        preview, scope = _body(kind, fields, truncated)
    item["reading_preview"], item["scope_ref"] = preview, _scope(row, scope)
    if kind == "atom_revision":
        item["display_kind"] = fields.get("kind")
    if kind == "revision_proposal_revision":
        payload = fields.get("payload", {})
        item["proposal"] = {
            "status": fields.get("status"),
            "eligibility": fields.get("eligibility"),
            "operation": fields.get("operation"),
            "target_kind": payload.get("kind") if isinstance(payload, dict) else None,
        }
    return item


async def _gather_cards(backend, rows, boundary, metadata_only=None):
    sem = asyncio.Semaphore(_CARD_CONCURRENCY)

    async def load(row):
        if metadata_only and row["row_id"] in metadata_only:
            return {**_metadata_card(row), "reading_preview": None}
        async with sem:
            return await _card(backend, row, boundary)

    items = list(await asyncio.gather(*(load(row) for row in rows)))
    return None if any(item is None for item in items) else items


async def read_memories(backend, query=None, after=None, expected_frontier=None):
    identity, position = None, None
    if after is not None:
        try:
            cursor = _decode(after.encode("utf-8"))
        except (AttributeError, BackendError) as error:
            raise BackendError("invalid_input") from error
        if not isinstance(cursor, dict) or set(cursor) != {"frontier", "data_identity", "after"}:
            raise BackendError("invalid_input")
        if not isinstance(cursor["after"], dict):
            raise BackendError("invalid_input")
        if expected_frontier is not None and expected_frontier != cursor["frontier"]:
            raise BackendError("invalid_input")
        expected_frontier, identity = cursor["frontier"], cursor["data_identity"]
        position = json.dumps(cursor["after"], separators=(",", ":"), ensure_ascii=False)
    result = await backend.read_batch([{"kind": "memories", "query": query, "after": position, "limit": 32}],
                                      expected_frontier, identity)
    if result["kind"] == "conflict":
        return result
    boundary = result["page"]["state"]
    page = result["page"]["items"][0]["page"]
    items = await _gather_cards(backend, page["records"], boundary)
    if items is None:
        return {"kind": "conflict"}
    cursor = None
    if page["next_cursor"] is not None:
        cursor = json.dumps({"frontier": boundary["frontier"], "data_identity": boundary["data_identity"],
                             "after": _decode(page["next_cursor"].encode("utf-8"))}, separators=(",", ":"), ensure_ascii=False)
    return {"kind": "memories", **page, "items": items, "frontier": boundary["frontier"], "next_cursor": cursor,
            "status": "ready" if page["counts_complete"] else "partial"}


def _count(value, complete, unit):
    return {"count": value, "unit": unit,
            "basis": "unknown" if value is None else "exact" if complete else "lower_bound"}


def _generation(work, summary_count, metadata_complete, complete, config_hash):
    observations = []
    run = work["last_run"]
    if summary_count is None or summary_count == 0:
        if work["no_inputs"] and complete:
            observations.append("no_inputs")
        if work["llm_enabled"] is False:
            observations.append("llm_disabled")
        if work["episode_enrichment_enabled"] is False:
            observations.append("episode_enrichment_disabled")
        if (work["open_work_count"] or 0) > 0:
            observations.append("work_in_progress")
        if run and bytes(run["effective_config_hash"]).hex() == config_hash:
            if run["status"] == "budget_exhausted":
                observations.append("last_attempt_budget_exhausted")
            elif run["status"] in ("provider_unavailable", "provider_failed"):
                observations.append("last_attempt_provider_unavailable")
        if not observations or not metadata_complete or summary_count is None:
            observations.append("not_read")
    return {"observations": observations, "llm_enabled": work["llm_enabled"],
            "episode_enrichment_enabled": work["episode_enrichment_enabled"],
            "last_run": {key: value for key, value in run.items() if key != "effective_config_hash"} if run else None}


async def read_overview(backend, query, expected_frontier=None):
    query = backend._overview_query(query)
    limit = query["limit"]
    # At most five finite selectors; each Native batch stays within its 64-record aggregate budget.
    scope = {key: query[key] for key in ("selection", "include_global", "time_range")}
    time_range = scope["time_range"]
    order = "event_newest" if time_range and time_range["basis"] == "event" else "recorded_newest"
    requests = [{"kind": "memories", "query": {**scope, "kind": kind, "order": order}, "limit": limit}
                for kind in ("summaries", "facts_and_constraints", "methods")]
    requests.extend({"kind": kind, "query": query} for kind in ("work", "review"))
    batch_size = max(1, 64 // limit)
    attempts = 3 if expected_frontier is None else 1
    parts, boundary = [], None
    for _ in range(attempts):
        parts, boundary, batch_frontier, identity = [], None, expected_frontier, None
        conflicted = False
        for start in range(0, len(requests), batch_size):
            result = await backend.read_batch(requests[start:start + batch_size], batch_frontier, identity)
            if result["kind"] == "conflict":
                conflicted = True
                break
            boundary = result["page"]["state"]
            batch_frontier, identity = boundary["frontier"], boundary["data_identity"]
            parts.extend(part["page"] for part in result["page"]["items"])
        if not conflicted:
            break
    else:
        return {"kind": "conflict"}
    summaries, facts, methods, work, reviews = parts
    scope_available = all(page["scope_available"] for page in (summaries, facts, methods, work, reviews))
    metadata_complete = all(page["counts_complete"] for page in (summaries, facts, methods, work, reviews))
    formal_count = None
    if facts["matching_count"] is not None and methods["matching_count"] is not None:
        formal_count = facts["matching_count"] + methods["matching_count"]
        if formal_count >= 1 << 64:
            raise BackendError("invalid_read_response")
    changes = facts["records"] + methods["records"]
    if order == "event_newest" and any(row["event_time_us"] is None for row in changes):
        raise BackendError("invalid_read_response")
    changes.sort(key=lambda row: (-row["event_time_us"] if order == "event_newest" else 0,
                                  -row["source_event_seq"], row["row_id"]))
    metadata_only = set(reviews["metadata_only_refs"])
    section_specs = (
        ("summaries", summaries["records"], None),
        ("changes", changes[:limit], None),
        ("unresolved", work["records"], None),
        ("reviews", reviews["records"], metadata_only),
    )
    gathered = await asyncio.gather(*(
        _gather_cards(backend, rows, boundary, meta_only)
        for _, rows, meta_only in section_specs
    ))
    if any(cards is None for cards in gathered):
        return {"kind": "conflict"}
    sections = {name: cards for (name, _, _), cards in zip(section_specs, gathered)}
    complete = scope_available and metadata_complete and all(
        (item["reading_preview"] or {}).get("state") == "ready" or item["stable_key"] in metadata_only
        for cards in sections.values() for item in cards)
    return {"kind": "memory_overview", "page": {
        **sections, "frontier": boundary["frontier"], "observed_at_us": time.time_ns() // 1000,
        "query": query, "scope_available": scope_available, "complete": complete, "review_reasons": reviews["reasons"],
        "summary_count": _count(summaries["matching_count"], summaries["counts_complete"], "current_summary_revisions"),
        "formal_count": _count(formal_count, facts["counts_complete"] and methods["counts_complete"], "current_formal_revisions"),
        "loop_count": _count(work["loop_count"], work["counts_complete"], "open_loop_entries"),
        "review_count": _count(reviews["matching_count"], reviews["counts_complete"], "pending_review_items"),
        "generation": _generation(work, summaries["matching_count"], metadata_complete, complete, boundary["effective_config_hash"]),
    }}
