"""Source and revision reading models. Native owns identities, visibility, metadata counts and keyset selection."""
import asyncio
import json
from datetime import datetime
from pathlib import PurePosixPath

from .backend import BackendError, _bounded_text, _decode, _read_boundary, normalize_source_query, normalize_archive_query
from .memories import _metadata_card
from .content import OPENABLE_DETAIL_KINDS, _decode_cursor

_REFERENCE_ALGORITHM = "source_revision_reference_metadata_v23"
_ARCHIVE_ALGORITHM = "source_archive_metadata_v1"
_SESSION_EPISODES_ALGORITHM = "session_episodes_v1"
_CATALOG_ALGORITHM = "scoped_source_metadata_v1"
_BODY_LABELS = {
    "not_imported": "未导入", "queued": "排队中", "importing": "导入中", "imported": "已导入",
    "blocked_untrusted": "项目未信任", "blocked_unapproved": "已撤销授权", "blocked_scope_unresolved": "未归属项目",
    "partial": "部分导入", "failed": "导入失败", "source_replaced": "原文件已变更",
}
_BODY_TONES = {
    "imported": "ok",
    "queued": "warn",
    "importing": "warn",
    "partial": "warn",
    "failed": "danger",
    "blocked_untrusted": "danger",
    "blocked_unapproved": "danger",
    "blocked_scope_unresolved": "danger",
    "source_replaced": "danger",
}
_SOURCE_HOST_LABELS = {
    "codex_rollout_jsonl_v1": "Codex",
    "pi_session_jsonl_v1": "Pi",
    "agy_transcript_jsonl_v1": "AGY",
}
_REVISION_ALGORITHM = "revision_metadata_v1"


def _source_time(value):
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(int(value) / 1_000_000).strftime("%Y-%m-%d %H:%M")
    except (ValueError, TypeError, OverflowError, OSError):
        return str(value)


def _format_time_range(started_us, ended_us):
    if started_us is not None and ended_us is not None and ended_us < started_us:
        ended_us = None
    start, end = _source_time(started_us), _source_time(ended_us)
    if start and end and end != start:
        return f"{start} – {end[11:]}" if start[:10] == end[:10] else f"{start} – {end}"
    return start or end


def _project_name(workspace_hint):
    if not workspace_hint:
        return None
    cleaned = workspace_hint.rstrip("/\\")
    if not cleaned:
        return workspace_hint
    return PurePosixPath(cleaned.replace("\\", "/")).name or cleaned


def _short_session_id(session_id):
    if not session_id:
        return ""
    return session_id[:8] if len(session_id) > 12 else session_id


def _human_size(value):
    try:
        size = int(value)
    except (ValueError, TypeError):
        return str(value)
    if size < 1024:
        return f"{size} B"
    for unit in ("KB", "MB", "GB"):
        size /= 1024.0
        if size < 1024.0 or unit == "GB":
            return f"{size:.1f} {unit}"


def _source_entry(record):
    origin, through, earlier = (record[key] for key in ("observed_end", "archived_through", "earlier_through"))
    body_state = record["body_state"]
    file_size = record.get("file_size")
    size_label = _human_size(file_size) if file_size is not None else None
    if through is not None and file_size is not None:
        progress = f"已归档 {_human_size(through)} / {size_label}"
    elif through is not None:
        progress = f"已归档 {_human_size(through)}"
    else:
        progress = "尚未归档"
    has_archive = through is not None or earlier is not None or body_state in ("imported", "partial", "source_replaced")
    access_decision = record.get("access_decision")
    can_revoke_access = access_decision != "revoked" and (
        access_decision is not None
        or origin is not None
        or through is not None
        or body_state in ("queued", "importing", "imported", "partial", "source_replaced")
    )
    has_unimported_tail = (
        body_state == "imported" and file_size is not None and through is not None and int(file_size) > int(through)
    )
    can_queue_import = body_state in ("not_imported", "failed", "partial", "source_replaced", "blocked_unapproved") or has_unimported_tail
    retained_note = "此条目来自历史归档记录，当前原文件的项目归属可能已变化。"
    project_name = _project_name(record.get("workspace_hint"))
    title = record.get("title") or None
    updated_candidates = [v for v in (record.get("ended_at_us"), record.get("file_mtime_us")) if v is not None]
    updated_at_us = max(updated_candidates) if updated_candidates else record.get("started_at_us")
    return {
        **record,
        "title": title,
        "is_subagent": bool(record.get("is_subagent", False)),
        "project_name": project_name,
        "short_session_id": _short_session_id(record["session_id"]),
        "selection_note": retained_note if record["selection_basis"] == "retained_record" else None,
        "body_label": _BODY_LABELS.get(body_state, body_state),
        "body_tone": _BODY_TONES.get(body_state, "muted"),
        "host_label": _SOURCE_HOST_LABELS.get(record.get("source_format"), "来源"),
        "progress_label": progress,
        "size_label": size_label,
        "has_archive": has_archive,
        "can_queue_import": can_queue_import,
        "can_revoke_access": can_revoke_access,
        "has_unimported_tail": has_unimported_tail,
        "started_short": _source_time(record["started_at_us"]),
        "updated_short": _source_time(updated_at_us),
        "time_range_label": _format_time_range(record["started_at_us"], updated_at_us),
    }


async def read_source_catalog(backend, query=None, after=None, frontier=None, limit=32):
    query = normalize_source_query(query)
    expected, identity = _read_boundary(frontier, None)
    position = None
    if after is not None:
        cursor = _decode_cursor(after)
        if (not isinstance(cursor, dict) or set(cursor) != {"algorithm", "query", "frontier", "data_identity", "position"}
            or cursor["algorithm"] != _CATALOG_ALGORITHM or cursor["query"] != query):
            raise BackendError("invalid_input")
        expected, identity = _read_boundary(cursor["frontier"], cursor["data_identity"])
        if expected is None or identity is None or expected != frontier:
            raise BackendError("invalid_input")
        position = cursor["position"]
        if not isinstance(position, str):
            raise BackendError("invalid_input")
    result = await backend.read_batch([{"kind":"sources", "query":query, "after":position, "limit":limit}], expected, identity)
    if result["kind"] == "conflict":
        return result
    batch = result["page"]
    if len(batch["items"]) != 1 or batch["items"][0]["kind"] != "sources":
        raise BackendError("invalid_read_response")
    page = batch["items"][0]["page"]
    if page["query"] != query:
        raise BackendError("invalid_read_response")
    next_cursor = None
    if page["next"] is not None:
        next_cursor = json.dumps({"algorithm":_CATALOG_ALGORITHM, "query":query, "frontier":batch["state"]["frontier"],
            "data_identity":batch["state"]["data_identity"], "position":page["next"]}, ensure_ascii=False, separators=(",", ":"))
        if len(next_cursor.encode()) > 4096:
            raise BackendError("invalid_read_response")
    entries = [_source_entry(record) for record in page["records"]]
    if query["selection"]["kind"] == "task" and page["state"] == "ready":
        final = await backend.read_batch([{"kind":"sources", "query":query, "after":position, "limit":limit}],
            None, batch["state"]["data_identity"])
        if final["kind"] == "conflict":
            return final
        final_state = final["page"]["state"]
        current = final["page"]["items"][0]["page"]
        if (final_state["data_identity"] != batch["state"]["data_identity"]
            or final_state["effective_config_hash"] != batch["state"]["effective_config_hash"]
            or final_state["frontier"] < batch["state"]["frontier"]
            or current["query"] != query
            or current["state"] == "ready" and current["selection_ref"] != page["selection_ref"]):
            return {"kind":"conflict"}
        page = current
        entries = [_source_entry(record) for record in page["records"]]
        if page["next"] is None:
            next_cursor = None
    groups = {}
    for entry in entries:
        groups.setdefault(entry["session_id"], []).append(entry)
    return {"kind":"source_catalog", "page":{"query":query, "entries":entries,
        "groups":[{"session_id":session, "entries":items} for session, items in groups.items()],
        "frontier":batch["state"]["frontier"], "data_identity":batch["state"]["data_identity"],
        "next_cursor":next_cursor, "matching_count":page["matching_count"], "state":page["state"],
        "count_basis":{"unit":"source_instance", "range":{"kind":"committed_catalogue", "query":query},
                      "time_kind":"current", "accuracy":"exact" if page["matching_count"] is not None else "unknown"}}}


async def _read_keyset_page(backend, item, after, expected, identity):
    result = await backend.read_batch([item], expected, identity)
    if result["kind"] == "conflict" and after is not None and identity is not None and expected is not None:
        probe = {"kind": "sources", "query": {"selection": {"kind": "all"}}, "after": None, "limit": 1}
        fresh = await backend.read_batch([probe], None, identity)
        if fresh["kind"] == "metadata_batch" and fresh["page"]["state"]["frontier"] >= expected:
            result = await backend.read_batch([item], fresh["page"]["state"]["frontier"], identity)
    return result


async def read_session_episodes(
    backend, session_id, source_instance_id=None, after=None, frontier=None, data_identity=None, limit=32, descending=False
):
    if (
        type(limit) is not int
        or not 1 <= limit <= 32
        or type(descending) is not bool
        or not _bounded_text(session_id, 512)
        or (source_instance_id is not None and not _bounded_text(source_instance_id, 1024))
    ):
        raise BackendError("invalid_input")
    expected, identity = _read_boundary(frontier, data_identity)
    position = None
    if after is not None:
        cursor = _decode_cursor(after)
        expected_keys = {"algorithm", "session_id", "source_instance_id", "frontier", "data_identity", "position"}
        cursor_keys = set(cursor) - {"descending"} if isinstance(cursor, dict) else set()
        cursor_desc = cursor.get("descending", False) if isinstance(cursor, dict) else None
        if (not isinstance(cursor, dict) or cursor_keys != expected_keys
            or type(cursor_desc) is not bool or cursor_desc != descending
            or cursor["algorithm"] != _SESSION_EPISODES_ALGORITHM
            or cursor["session_id"] != session_id
            or cursor["source_instance_id"] != source_instance_id):
            raise BackendError("invalid_input")
        expected, identity = _read_boundary(cursor["frontier"], cursor["data_identity"])
        if expected is None or identity is None or (frontier is not None and expected != frontier):
            raise BackendError("invalid_input")
        position = cursor["position"]
        if not isinstance(position, str) or not 0 < len(position.encode()) <= 512:
            raise BackendError("invalid_input")
    item = {
        "kind": "session_episodes",
        "session_id": session_id,
        "source_instance_id": source_instance_id,
        "after": position,
        "limit": limit,
        "descending": descending,
    }
    result = await _read_keyset_page(backend, item, after, expected, identity)
    if result["kind"] == "conflict":
        return result
    batch = result["page"]
    if len(batch["items"]) != 1 or batch["items"][0]["kind"] != "session_episodes":
        raise BackendError("invalid_read_response")
    page = batch["items"][0]["page"]
    if page["session_id"] != session_id or page["source_instance_id"] != source_instance_id:
        raise BackendError("invalid_read_response")
    next_cursor = None
    if page["next"] is not None:
        next_cursor = json.dumps(
            {
                "algorithm": _SESSION_EPISODES_ALGORITHM,
                "session_id": session_id,
                "source_instance_id": source_instance_id,
                "frontier": batch["state"]["frontier"],
                "data_identity": batch["state"]["data_identity"],
                "position": page["next"],
                "descending": descending,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )
        if len(next_cursor.encode()) > 4096:
            raise BackendError("invalid_read_response")
    return {
        "kind": "session_episodes",
        "page": {
            **page,
            "frontier": batch["state"]["frontier"],
            "data_identity": batch["state"]["data_identity"],
            "next_cursor": next_cursor,
        },
    }



def _inline_directory(text, info, total):
    if info["source_kind"] not in ("codex_hook", "pi_hook", "agy_hook") or info["record"]["presentation"] != "inline" or total > 32768:
        return None
    if total != info["source"]["protected_bytes"] or len(text.encode()) != total:
        return None
    try:
        value = _decode(text.encode())
    except (BackendError, ValueError, UnicodeError):
        return None
    if not isinstance(value, dict) or value.get("session_id") != info["source_session_ref"]:
        return None
    directory = value.get("cwd")
    if (not isinstance(directory, str) or not directory.startswith("/") or len(directory.encode()) > 4096
        or ".." in PurePosixPath(directory).parts or any(ord(char) < 32 or 127 <= ord(char) < 160 for char in directory)):
        return None
    return directory


async def _source_preview(backend, reference, revision, meta):
    info, identity = meta["info"], meta["state"]["data_identity"]
    chunks, offset, total = [], 0, None
    # At most 64KiB of the stored presentation, not the CAS record; UTF-8 boundaries may require a ninth window.
    for _ in range(9):
        reply = await backend.read_source_window(reference, revision, {"offset":offset, "length":8192},
            identity, info["source"], field="presentation")
        if reply["kind"] == "conflict":
            return "conflict", None, None
        page = reply["page"]
        if page["content_state"] != "ready":
            return page["content_state"], None, None
        window = page["window"]
        if (page["source"] != info["source"] or page["selection"] != meta["selection"]
            or page["state"]["data_identity"] != identity
            or page["default_retrieval_suppressed"] != info["record"]["default_retrieval_suppressed"]):
            return "conflict", None, None
        if (window is None or window["start"] != offset or window["end"] - offset != len(window["text"].encode())
            or total is not None and total != window["total_bytes"] or window["end"] <= offset < window["total_bytes"]):
            raise BackendError("invalid_read_response")
        chunks.append(window["text"])
        offset, total = window["end"], window["total_bytes"]
        if offset >= min(total, 65536):
            text = "".join(chunks).encode()[:65536].decode("utf-8", errors="ignore")
            return "ready", text, total
    raise BackendError("invalid_read_response")


async def read_source_detail(backend, reference, frontier, revision, object_kind):
    """A gated immutable source pair; labels and stored-text preview are Python projections, not source authority."""
    if object_kind not in ("source_receipt", "source_observation"):
        raise BackendError("invalid_input")
    reply = await backend.read_record_window(reference, revision)
    if reply["kind"] == "conflict":
        return reply
    meta = reply["page"]
    if meta["state"]["frontier"] < frontier:
        return {"kind":"conflict"}
    row = meta["metadata"]
    if row is None:
        return {"kind":"detail", "items":[]}
    if row["object_kind"] != object_kind or revision is not None and row["current_revision_id"] != revision:
        raise BackendError("invalid_input")
    revision, state, info = row["current_revision_id"], meta["content_state"], meta["info"]
    evidence, context = None, None
    if state == "ready":
        if info is None or info["kind"] != "source":
            raise BackendError("invalid_read_response")
        record, source = info["record"], info["source"]
        text, total, presentation = None, None, None
        if record["presentation"] in ("inline", "preview"):
            state, text, total = await _source_preview(backend, reference, revision, meta)
            if state == "conflict":
                return {"kind":"conflict"}
            if state == "ready":
                presentation = {"kind":"inline" if record["presentation"] == "inline" and len(text.encode()) == total else "preview",
                                "text":text}
        elif record["presentation"] == "non_text":
            presentation = {"kind":"unavailable"}
        if state == "ready":
            directory = None
            catalog = await backend.read_batch([{"kind":"sources", "query":{
                "session_id":None, "source_instance_id":source["source_instance_ref"], "unassigned_only":False,
                "include_subagents":True, "imported_only":False}, "limit":2}],
                expected_data_identity=meta["state"]["data_identity"])
            if catalog["kind"] == "conflict":
                return catalog
            records = catalog["page"]["items"][0]["page"]["records"]
            if (len(records) == 1 and records[0]["source_revision"] == source["source_revision"]
                and (path := records[0]["workspace_hint"]) is not None):
                directory = {"path":path, "origin":"catalogue"}
            if directory is None and text is not None and (path := _inline_directory(text, info, total)) is not None:
                directory = {"path":path, "origin":"record"}
            context = {"directory":directory, "session":info["source_session_ref"], "event_time_us":record["event_time_us"],
                "recorded_at_us":record["recorded_at_us"], "event_time_provenance":record.get("event_time_provenance")}
            evidence = {"source_kind":info["source_kind"], "observation_role":record["observation_role"],
                "source_role":record["source_role"], "content_trust":record["content_trust"],
                "capture_completeness":record["completeness"], "protected_length":source["protected_bytes"],
                "original_length":source["original_bytes"], "archive_mode":record["archive_mode"],
                "protected_presentation":presentation,
                "default_retrieval_suppressed":record["default_retrieval_suppressed"]}
    final = await backend.read_record_window(reference, revision,
        data_identity=meta["state"]["data_identity"], selection=meta["selection"])
    if final["kind"] == "conflict":
        return final
    current = final["page"]
    if current["metadata"] != row or current["selection"] != meta["selection"]:
        return {"kind":"conflict"}
    if current["content_state"] != "ready":
        state, evidence, context = current["content_state"], None, None
    elif current["info"] != info or current["state"]["data_identity"] != meta["state"]["data_identity"]:
        return {"kind":"conflict"}
    return {"kind":"detail", "items":[{**row, "stable_key":row["row_id"], "object_ref":row["object_id"],
        "revision_ref":revision, "evidence_detail":evidence, "source_context":context, "source_state":state}]}


async def read_source_links(backend, reference, frontier, revision, after=None, limit=32, *, data_identity=None):
    if type(limit) is not int or not 1 <= limit <= 32:
        raise BackendError("invalid_input")
    expected, identity = _read_boundary(frontier, data_identity)
    position, bound = None, {"stable_key":reference, "revision_ref":revision}
    if after is not None:
        cursor = _decode_cursor(after)
        if (not isinstance(cursor, dict) or set(cursor) != {"algorithm", "reference", "frontier", "data_identity", "position"}
            or cursor["algorithm"] != _REFERENCE_ALGORITHM or cursor["reference"] != bound):
            raise BackendError("invalid_input")
        selected, identity = _read_boundary(cursor["frontier"], cursor["data_identity"])
        if selected is None or identity is None or selected != expected or not isinstance(cursor["position"], str):
            raise BackendError("invalid_input")
        position = cursor["position"]
    item = {"kind":"references", "reference":bound, "after":position, "limit":limit}
    # A standalone first page may choose a watermark; a continuation or embedded view keeps its boundary.
    result = await backend.read_batch([item], expected if identity is not None else None, identity)
    if result["kind"] == "conflict":
        return result
    batch = result["page"]
    if len(batch["items"]) != 1 or batch["items"][0]["kind"] != "references":
        raise BackendError("invalid_read_response")
    state, page = batch["state"], batch["items"][0]["page"]
    if expected is not None and state["frontier"] < expected:
        return {"kind":"conflict"}
    items, unavailable = [], []
    selection = page["selection"]
    owner = selection["object_kind"] if selection is not None else None
    for record in page["records"]:
        if record["content_state"] == "ready":
            row = _metadata_card(record["metadata"])
            row["declared_references"] = record["references"]
            row["usage_at_negative"] = owner == "procedure_negative_evidence" and row["object_kind"] == "procedure_usage_revision"
            row["initial_negative_review"] = owner == "procedure_negative_evidence" and row["object_kind"] == "procedure_negative_review"
            row["openable"] = bool(row["revision_ref"] and row["object_kind"] in OPENABLE_DETAIL_KINDS)
            items.append(row)
        else:
            unavailable.append({"references":record["references"], "state":record["content_state"]})
    next_cursor = None
    if page["next"] is not None:
        next_cursor = json.dumps({"algorithm":_REFERENCE_ALGORITHM, "reference":bound, "frontier":state["frontier"],
            "data_identity":state["data_identity"], "position":page["next"]}, ensure_ascii=False, separators=(",", ":"))
        if len(next_cursor.encode()) > 4096:
            raise BackendError("invalid_read_response")
    return {"kind":"source_links", "frontier":state["frontier"], "status":page["content_state"], "items":items,
        "unavailable":unavailable, "matching_count":page["matching_count"], "next_cursor":next_cursor,
        "count_basis":{"unit":"direct_reference_result", "accuracy":"exact" if page["matching_count"] is not None else "unknown",
                       "time_kind":"current", "range":{"reference":bound}}}


def _archive_progress(query, facts):
    if facts is None:
        return None
    end, fence, earlier = (facts[key] for key in ("confirmed_through", "earlier_fence", "earlier_through"))
    length = facts["observed_file_bytes"]
    historical = query["source_revision"] != facts["catalog_source_revision"]
    notes = []
    if historical:
        notes.append("当前查看的是历史归档版本，原文件后续已产生新版本。")
    if facts["replacement_recorded"]:
        notes.append("该版本在原文件改写后重新归档。")
    if facts["observed_end"] is not None:
        start = facts["record_start"]
        if start is not None:
            notes.append(f"增量同步从 {_human_size(start)} 处开始（授权前的内容不会自动导入）。")
        else:
            notes.append("等待定位到下一条完整记录后开始增量同步。")
    if fence is not None:
        if facts["earlier_commitment"]:
            notes.append(f"前半段已归档至 {_human_size(earlier)}。")
        if earlier < fence:
            notes.append(f"前半段 {_human_size(earlier)} – {_human_size(fence)} 尚未导入。")
    if facts["forward_commitment"]:
        notes.append(f"已归档至 {_human_size(end)}。")
    elif end is None:
        notes.append("该版本尚未完成任何归档写入。")
    if length is not None:
        notes.append(f"上次扫描文件大小为 {_human_size(length)}。")
        if end is not None and end < length:
            notes.append(f"末尾还有 {_human_size(length - end)} 尚未导入。")
        elif end is not None and end > length:
            notes.append("原文件已变短，当前仅保留先前的归档内容。")
    if historical:
        status, label = "historical_revision", "历史归档版本"
    elif facts["body_state"] == "source_replaced" or length is not None and end is not None and length < end:
        status, label = "source_changed", "原文件已改写或变短"
    elif (facts["body_state"] == "imported" and facts["metadata_state"] == "indexed" and end == length
          and facts["forward_commitment"] and (fence is None or earlier == fence)):
        status, label = "observed_eof", "已完整归档"
    elif facts["observed_end"] is not None and facts["record_start"] is None:
        status, label = "boundary_pending", "等待同步起点"
    elif end is None:
        status, label = "unprocessed", "尚未归档"
    else:
        status, label = "partial", "部分已归档"
    return {"status":status, "label":label, "notes":notes, "capture_gaps":facts.get("capture_gaps")}


async def read_source_archive(backend, query, after=None, frontier=None, limit=32):
    if type(limit) is not int or not 1 <= limit <= 32:
        raise BackendError("invalid_input")
    query = normalize_archive_query(query)
    expected, identity = _read_boundary(frontier, None)
    position = None
    if after is not None:
        cursor = _decode_cursor(after)
        if (not isinstance(cursor, dict) or set(cursor) != {"algorithm", "query", "frontier", "data_identity", "position"}
            or cursor["algorithm"] != _ARCHIVE_ALGORITHM or cursor["query"] != query):
            raise BackendError("invalid_input")
        expected, identity = _read_boundary(cursor["frontier"], cursor["data_identity"])
        if expected is None or identity is None or (frontier is not None and expected != frontier) or not isinstance(cursor["position"], dict):
            raise BackendError("invalid_input")
        position = cursor["position"]
    item = {"kind":"archive", "query":query, "after":position, "limit":limit}
    result = await _read_keyset_page(backend, item, after, expected, identity)
    if result["kind"] == "conflict":
        return result
    batch = result["page"]
    if len(batch["items"]) != 1 or batch["items"][0]["kind"] != "archive":
        raise BackendError("invalid_read_response")
    original = batch["items"][0]["page"]
    if original["query"] != query:
        raise BackendError("invalid_read_response")
    page = {**original}
    identity, expected = batch["state"]["data_identity"], batch["state"]["frontier"]
    if page["state"] == "ready" and query["kind"] == "records":
        raw_records = page["entries"]["records"]
        preview_indices = [
            idx for idx, record in enumerate(raw_records)
            if record["presentation"] in ("inline", "preview")
        ]
        previews = {}
        if preview_indices:
            sem = asyncio.Semaphore(6)

            async def _fetch_preview(idx):
                record = raw_records[idx]
                async with sem:
                    return idx, await backend.read_source_window(
                        record["stable_key"], record["observation_id"],
                        {"offset": 0, "length": 1024}, identity, field="presentation",
                    )

            for idx, reply in await asyncio.gather(*(_fetch_preview(i) for i in preview_indices)):
                previews[idx] = reply
        records = []
        for idx, record in enumerate(raw_records):
            row = {**record, "preview": None, "preview_truncated": False}
            if idx in previews:
                reply = previews[idx]
                if reply["kind"] == "conflict":
                    return reply
                value = reply["page"]
                if value["content_state"] != "ready":
                    page.update(state=value["content_state"], matching_count=None, next=None)
                    records.clear()
                    break
                source, window = value["source"], value["window"]
                if (source["source_instance_ref"] != query["source_instance_id"] or source["source_revision"] != query["source_revision"]
                    or source["observation_ref"] != record["observation_id"] or source["receipt_ref"] != record["receipt_id"]
                    or value["state"]["data_identity"] != identity
                    or value["default_retrieval_suppressed"] != record["default_retrieval_suppressed"]):
                    return {"kind":"conflict"}
                if window is None or window["start"] != 0 or window["end"] != len(window["text"].encode()) or window["end"] > 1024:
                    raise BackendError("invalid_read_response")
                row["preview"], row["preview_truncated"] = window["text"], window["end"] < window["total_bytes"]
            records.append(row)
        page["entries"] = {"kind":"records", "records":records}
        if preview_indices:
            # Recheck current permissions/visibility after secondary preview reads without rejecting
            # harmless background appends that advance frontier during preview reads.
            final = (
                await _read_keyset_page(backend, item, after, expected, identity)
                if after is not None
                else await backend.read_batch([item], None, identity)
            )
            if final["kind"] == "conflict":
                return final
            final_state = final["page"]["state"]
            current = final["page"]["items"][0]["page"]
            if current["state"] != "ready":
                page = {**current}
            elif (final_state["data_identity"] != identity
                  or final_state["effective_config_hash"] != batch["state"]["effective_config_hash"]
                  or final_state["frontier"] < expected
                  or current["entries"] != original["entries"]):
                return {"kind":"conflict"}
            else:
                expected = final_state["frontier"]
    next_cursor = None
    if page["next"] is not None:
        next_cursor = json.dumps({"algorithm":_ARCHIVE_ALGORITHM, "query":query, "frontier":expected,
            "data_identity":identity, "position":page["next"]}, ensure_ascii=False, separators=(",", ":"))
        if len(next_cursor.encode()) > 4096:
            raise BackendError("invalid_read_response")
    return {"kind":"source_archive", "page":{**page, "progress":_archive_progress(query, page["progress"]),
        "frontier":expected, "next_cursor":next_cursor,
        "count_basis":{"unit":"archive_revision" if query["kind"] == "revisions" else "retained_source_record",
                       "range":query, "time_kind":"current", "accuracy":"exact" if page["matching_count"] is not None else "unknown"}}}


async def read_revisions(backend, reference, frontier, revision, after=None, limit=32):
    source = {"stable_key":reference, "revision_ref":revision}
    position, expected, identity = None, None, None
    if after is not None:
        cursor = _decode_cursor(after)
        if not isinstance(cursor, dict) or set(cursor) != {"algorithm", "reference", "frontier", "data_identity", "position"}:
            raise BackendError("invalid_input")
        if cursor["algorithm"] != _REVISION_ALGORITHM or cursor["reference"] != source:
            raise BackendError("invalid_input")
        expected, identity = _read_boundary(cursor["frontier"], cursor["data_identity"])
        if expected is None or identity is None or expected != frontier:
            raise BackendError("invalid_input")
        position = cursor["position"]
        if not isinstance(position, dict):
            raise BackendError("invalid_input")
    reply = await backend.read_batch([{"kind":"revisions", "reference":source, "after":position, "limit":limit}], expected, identity)
    if reply["kind"] == "conflict":
        return reply
    batch = reply["page"]
    if batch["state"]["frontier"] < frontier or len(batch["items"]) != 1 or batch["items"][0]["kind"] != "revisions":
        return {"kind":"conflict"}
    page = batch["items"][0]["page"]
    if page["reference"] != source:
        raise BackendError("invalid_read_response")
    next_cursor = None
    if page["next"] is not None:
        next_cursor = json.dumps({"algorithm":_REVISION_ALGORITHM, "reference":source,
            "frontier":batch["state"]["frontier"], "data_identity":batch["state"]["data_identity"], "position":page["next"]},
            ensure_ascii=False, separators=(",", ":"))
        if len(next_cursor.encode()) > 4096:
            raise BackendError("invalid_read_response")
    return {"kind":"revisions", "frontier":batch["state"]["frontier"], "source_key":reference,
            "source_revision":revision,
            "items":[{**_metadata_card(row), "source_event_seq":row["source_event_seq"]} for row in page["records"]],
            "status":page["content_state"], "matching_count":page["matching_count"], "next_cursor":next_cursor}
