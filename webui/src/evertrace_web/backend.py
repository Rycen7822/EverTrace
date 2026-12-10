"""Closed kernel-read transport; data authority and page presentation are separate responsibilities."""

import asyncio
from importlib.metadata import PackageNotFoundError, version as package_version
import json
import math
import os
from pathlib import Path
import secrets
import socket
import stat
import struct
import time
import uuid

import orjson

from . import BackendError


def _bounded_text(value, max_bytes):
    return (
        isinstance(value, str)
        and 0 < len(value.encode()) <= max_bytes
        and not any(ord(char) < 32 or 127 <= ord(char) < 160 for char in value)
    )


def _default_build_id():
    try:
        return package_version("evertrace-web")
    except PackageNotFoundError:
        return "0.0.0"


def verify_peer(peer):
    if hasattr(socket, "SO_PEERCRED"):
        uid = struct.unpack("3i", peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
    elif hasattr(peer, "getpeereid"):
        uid = peer.getpeereid()[0]
    else:
        raise BackendError("peer_identity_unavailable")
    if uid != os.geteuid():
        raise BackendError("socket_changed")


def normalize_scope(value, boundary=False):
    if not isinstance(value, dict):
        raise BackendError("invalid_input")
    kind = value.get("kind")
    if not isinstance(kind, str):
        raise BackendError("invalid_input")
    if kind in ("all", "global", "unassigned") and not boundary and set(value) == {"kind"}:
        return {"kind": kind}
    field = {"task": "task_id", "repository": "repository_id", "worktree": "worktree_id"}.get(kind)
    if field is None or set(value) != {"kind", field} or not isinstance(value[field], str):
        raise BackendError("invalid_input")
    family, separator, payload = value[field].partition(":")
    if separator != ":" or family != {"task": "task", "repository": "repo", "worktree": "wt"}[kind]:
        raise BackendError("invalid_input")
    try:
        parsed = uuid.UUID(payload)
    except ValueError as error:
        raise BackendError("invalid_input") from error
    if str(parsed) != payload or parsed.version != 7 or parsed.variant != uuid.RFC_4122:
        raise BackendError("invalid_input")
    return {"kind": kind, field: value[field]}


def signed_microseconds(value):
    if value is None:
        return None
    if isinstance(value, str):
        digits = value[1:] if value.startswith("-") else value
        if not digits or not digits.isascii() or not digits.isdecimal() or len(value) > 20:
            raise BackendError("invalid_input")
        value = int(value)
    if type(value) is not int or not -(2**63) <= value < 2**63:
        raise BackendError("invalid_input")
    return value


def normalize_time_range(value):
    if value is None:
        return None
    if (
        not isinstance(value, dict)
        or set(value) != {"basis", "from_us", "until_us"}
        or value["basis"] not in ("event", "recorded")
    ):
        raise BackendError("invalid_input")
    return {
        "basis": value["basis"],
        "from_us": signed_microseconds(value["from_us"]),
        "until_us": signed_microseconds(value["until_us"]),
    }


MAX_FRAME = 1_048_576
HEALTH_CACHE_TTL = 5.0
GRACEFUL_DRAIN_SECONDS = 0.12
RECORD_DETAIL_LIMIT = 65535
REGISTERED_HOST_IDS = frozenset({"codex_installed", "pi_installed", "agy_installed"})
_NON_RETRYABLE_CODES = frozenset({
    "version_mismatch",
    "unsafe_namespace",
    "unsafe_socket",
    "socket_changed",
    "peer_identity_unavailable",
    "invalid_input",
    "maintenance_mode",
    "inactive_configuration",
})
_VALID_READ_KINDS = frozenset({
    "jobs",
    "metadata_batch",
    "stored_fields",
    "source_window",
    "record_window",
    "search",
    "review_records",
    "proposal_creation_scope",
    "negative_review_evidence",
    "proposal_review",
    "source_archive",
    "diagnostics",
    "repository_access_overview",
    "forget_preview",
    "repository_purge_preview",
    "export_download",
    "conflict",
})


def _decode(raw):
    def pairs(values):
        result = {}
        for key, value in values:
            if key in result:
                raise BackendError("invalid_frame")
            result[key] = value
        return result

    def nonfinite(value):
        raise BackendError("invalid_frame")

    def number(value):
        result = float(value)
        if not math.isfinite(result):
            raise BackendError("invalid_frame")
        return result

    return json.loads(
        raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=nonfinite, parse_float=number
    )


def _encode(value):
    # orjson intentionally converts non-finite floats to null; protocol must not.
    def finite(value):
        if isinstance(value, float) and not math.isfinite(value):
            raise BackendError("invalid_frame")
        if isinstance(value, dict):
            for item in value.values():
                finite(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                finite(item)

    finite(value)
    return orjson.dumps(value)


def _request_id():
    value = (
        ((time.time_ns() // 1_000_000) << 80)
        | (7 << 76)
        | (secrets.randbits(12) << 64)
        | (2 << 62)
        | secrets.randbits(62)
    )
    return str(uuid.UUID(int=value))


def _private_socket(path):
    for directory in (path.parent, path.parent.parent):
        info = directory.lstat()
        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise BackendError("unsafe_namespace")
    info = path.lstat()
    if (
        not stat.S_ISSOCK(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o600
    ):
        raise BackendError("unsafe_socket")
    return info.st_dev, info.st_ino, info.st_uid


def valid_procedure_usage_cursor(value):
    return isinstance(value, str) and len(value) == 128 and all(char in "0123456789abcdef" for char in value)


def _valid_uuid7(value):
    if not isinstance(value, str) or len(value) != 36:
        return False
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        return False
    return str(parsed) == value and parsed.version == 7 and parsed.variant == uuid.RFC_4122


def _valid_prefixed_id(value, prefix):
    return isinstance(value, str) and value.startswith(prefix) and _valid_uuid7(value[len(prefix):])


def _valid_wire_ref(value):
    return (
        isinstance(value, str)
        and 0 < len(value) <= 512
        and not any(ord(char) < 32 or 127 <= ord(char) < 160 for char in value)
    )


def valid_hex64(value):
    return isinstance(value, str) and len(value) == 64 and all(char in "0123456789abcdef" for char in value)


def parse_frontier(value, optional=False, positive=False):
    if optional and value is None:
        return None
    # Browser-visible 64-bit sequence values use decimal strings, never float.
    if isinstance(value, str) and value.isascii() and value.isdecimal() and len(value) <= 20:
        value = int(value)
    if type(value) is not int or not (1 if positive else 0) <= value < 2**64:
        raise BackendError("invalid_input")
    return value


def _read_boundary(frontier, identity):
    if frontier is not None and (type(frontier) is not int or not 0 <= frontier < 2**64):
        raise BackendError("invalid_input")
    if identity is not None:
        names = ("database_device", "database_inode", "incarnation")
        if not isinstance(identity, dict) or set(identity) != set(names):
            raise BackendError("invalid_input")
        if any(type(identity[name]) is not int or not 0 <= identity[name] < 2**64 for name in names):
            raise BackendError("invalid_input")
        identity = {name: identity[name] for name in names}
    return frontier, identity


def normalize_scope_query(query):
    query = {} if query is None else query
    if not isinstance(query, dict) or set(query) - {"parent", "name"}:
        raise BackendError("invalid_input")
    name, parent = query.get("name", ""), query.get("parent")
    if (not isinstance(name, str) or len(name.encode()) > 256 or name != name.strip()
        or any(ord(char) < 32 or 127 <= ord(char) < 160 for char in name)):
        raise BackendError("invalid_input")
    return {"parent":normalize_scope(parent, boundary=True) if parent is not None else None, "name":name}


def normalize_source_query(query):
    query = {} if query is None else query
    if not isinstance(query, dict) or set(query) - {
        "selection", "session_id", "source_instance_id", "unassigned_only", "include_subagents", "imported_only",
    }:
        raise BackendError("invalid_input")
    session, source = query.get("session_id"), query.get("source_instance_id")
    for value, limit in ((session, 512), (source, 1024)):
        if value is not None and (not isinstance(value, str) or not 0 < len(value.encode()) <= limit
            or any(ord(char) < 32 or 127 <= ord(char) < 160 for char in value)):
            raise BackendError("invalid_input")
    unassigned = query.get("unassigned_only", False)
    include_subagents = query.get("include_subagents", False)
    imported_only = query.get("imported_only", False)
    if type(unassigned) is not bool or type(include_subagents) is not bool or type(imported_only) is not bool:
        raise BackendError("invalid_input")
    return {
        "selection": normalize_scope(query.get("selection", {"kind": "all"})),
        "session_id": session,
        "source_instance_id": source,
        "unassigned_only": unassigned,
        "include_subagents": include_subagents,
        "imported_only": imported_only,
    }


def normalize_archive_query(query):
    if not isinstance(query, dict) or query.get("kind") not in ("revisions", "records"):
        raise BackendError("invalid_input")
    source = query.get("source_instance_id")
    if (not isinstance(source, str) or not 0 < len(source.encode()) <= 1024
        or any(ord(char) < 32 or 127 <= ord(char) < 160 for char in source)):
        raise BackendError("invalid_input")
    value = {"kind":query["kind"], "source_instance_id":source}
    allowed = set(value)
    if value["kind"] == "records":
        allowed |= {"source_revision", "from_sequence", "until_sequence"}
        revision = query.get("source_revision")
        if not isinstance(revision, str) or len(revision) != 64 or any(char not in "0123456789abcdef" for char in revision):
            raise BackendError("invalid_input")
        value["source_revision"] = revision
        for key in ("from_sequence", "until_sequence"):
            number = query.get(key)
            if isinstance(number, str):
                if not number or not number.isascii() or not number.isdecimal() or len(number) > 20:
                    raise BackendError("invalid_input")
                number = int(number)
            if number is not None and (type(number) is not int or not 0 <= number < 2**64):
                raise BackendError("invalid_input")
            value[key] = number
        if value["from_sequence"] is not None and value["until_sequence"] is not None and value["from_sequence"] >= value["until_sequence"]:
            raise BackendError("invalid_input")
    if set(query) - allowed:
        raise BackendError("invalid_input")
    return value


class _Channel:
    __slots__ = ("reader", "writer", "max_frame")

    def __init__(self):
        self.reader = None
        self.writer = None
        self.max_frame = MAX_FRAME

    def close(self):
        writer = self.writer
        self.reader = None
        self.writer = None
        self.max_frame = MAX_FRAME
        if writer is not None:
            writer.transport.abort()


class Backend:
    _READ_POOL_SIZE = 6

    def __init__(self, socket_path, config_hash, build_id=None):
        self.path = Path(socket_path)
        self.config_hash = config_hash
        self.build_id = _default_build_id() if build_id is None else build_id
        self._channels = [_Channel() for _ in range(self._READ_POOL_SIZE)]
        self._pool_loop = None
        self._idle_queue = None
        self._write_lock = None
        self._drain_tasks = set()
        self._health_cache = None
        self._health_at = 0.0
        self.cache_epoch = 0

    def _ensure_pool(self):
        loop = asyncio.get_running_loop()
        if self._pool_loop is not loop:
            self._close()
            self._pool_loop = loop
            self._idle_queue = asyncio.Queue()
            for channel in self._channels:
                self._idle_queue.put_nowait(channel)
            self._write_lock = asyncio.Lock()

    @property
    def confirmation_available(self):
        return True

    def _invalidate_health(self, *, clear_fields=False):
        self._health_cache = None
        self._health_at = 0.0
        if clear_fields:
            self.cache_epoch += 1

    def _close(self):
        for task in list(self._drain_tasks):
            task.cancel()
        self._drain_tasks.clear()
        self._invalidate_health(clear_fields=True)
        for channel in self._channels:
            channel.close()
        self._pool_loop = None
        self._idle_queue = None
        self._write_lock = None

    def close(self):
        self._close()

    async def health(self):
        return await self._request(None)

    async def search(self, query):
        result = await self._request({"kind": "search", "query": query})
        if result["kind"] not in ("search", "conflict"):
            raise BackendError("invalid_read_response")
        return result

    @staticmethod
    def _jobs_query(query=None):
        query = {} if query is None else query
        keys = {"expected_frontier", "expected_data_identity", "after", "job_id", "limit"}
        if not isinstance(query, dict) or set(query) - keys:
            raise BackendError("invalid_input")
        frontier, identity = _read_boundary(query.get("expected_frontier"), query.get("expected_data_identity"))
        after, selected = query.get("after"), query.get("job_id")
        for value in (after, selected):
            if value is not None:
                try:
                    parsed = uuid.UUID(value)
                except (TypeError, ValueError, AttributeError) as error:
                    raise BackendError("invalid_input") from error
                if str(parsed) != value or parsed.version != 7 or parsed.variant != uuid.RFC_4122:
                    raise BackendError("invalid_input")
        limit = query.get("limit", 1 if selected else 32)
        if type(limit) is not int or not 1 <= limit <= 64:
            raise BackendError("invalid_input")
        return {
            "expected_frontier": frontier,
            "expected_data_identity": identity,
            "after": after,
            "job_id": selected,
            "limit": limit,
        }

    async def jobs(self, query=None):
        result = await self._request({"kind": "jobs", "query": self._jobs_query(query)})
        if result["kind"] == "conflict":
            return result
        if result["kind"] != "jobs":
            raise BackendError("invalid_read_response")
        if result["page"]["state"]["effective_config_hash"] != self.config_hash:
            raise BackendError("inactive_configuration")
        return result

    @staticmethod
    def _memory_query(query=None):
        # Closed wire spellings/defaults, not policy: Rust owns axis combinations,
        # visibility, filtering and counts. Reject malformed enum JSON here rather
        # than misreporting the native codec's connection close as daemon loss.
        wire_values = {
            "kind": ("all", "summaries", "facts_and_constraints", "methods", "references"),
            "order": ("recorded_newest", "recorded_oldest", "event_newest", "event_oldest"),
            "epistemic_status": (
                None,
                "not_applicable",
                "unverified",
                "supported",
                "disputed",
                "refuted",
            ),
            "authority": (
                None,
                "user_explicit",
                "project_policy",
                "objective_evidence",
                "agent_inferred",
                "imported_claim",
            ),
            "atom_lifecycle": (None, "active", "superseded", "deprecated"),
            "vitality": (None, "active", "fading", "dormant"),
        }
        if query is None:
            query = {}
        if (
            not isinstance(query, dict)
            or set(query) - (wire_values.keys() | {"selection", "include_global", "time_range"})
            or any(
                value not in wire_values[key] for key, value in query.items() if key in wire_values
            )
        ):
            raise BackendError("invalid_input")
        include_global = query.get("include_global", False)
        if type(include_global) is not bool:
            raise BackendError("invalid_input")
        # Native canonical frames follow the declared field order, including null range.
        return {
            "selection": normalize_scope(query.get("selection", {"kind": "all"})),
            "include_global": include_global,
            **{key: query.get(key, values[0]) for key, values in wire_values.items()},
            "time_range": normalize_time_range(query.get("time_range")),
        }

    async def read_exact(self, revision_ref):
        if not isinstance(revision_ref, str) or not revision_ref or len(revision_ref.encode()) > 2048:
            raise BackendError("invalid_input")
        result = await self._request({"kind": "read_exact", "query": {"kind": "fields", "revision_ref": revision_ref}})
        if result["kind"] != "stored_fields":
            raise BackendError("invalid_read_response")
        if result["page"]["state"]["effective_config_hash"] != self.config_hash:
            raise BackendError("inactive_configuration")
        return result

    async def read_source_window(self, reference, revision, byte_range=None, data_identity=None, source=None, field="protected"):
        if any(not isinstance(value, str) or not value or len(value.encode()) > 512
               or any(ord(char) < 32 for char in value) for value in (reference, revision)):
            raise BackendError("invalid_input")
        if byte_range is not None:
            if (not isinstance(byte_range, dict) or set(byte_range) != {"offset", "length"}
                or type(byte_range["offset"]) is not int or not 0 <= byte_range["offset"] < 2**64 - 8193
                or type(byte_range["length"]) is not int or not 4 <= byte_range["length"] <= 8192):
                raise BackendError("invalid_input")
            byte_range = {key: byte_range[key] for key in ("offset", "length")}
        if field not in ("protected", "presentation"):
            raise BackendError("invalid_input")
        _, data_identity = _read_boundary(None, data_identity)
        if source is not None:
            keys = ("observation_ref", "receipt_ref", "source_instance_ref", "source_revision",
                    "source_record_identity", "payload_fingerprint", "protected_bytes", "original_bytes")
            if not isinstance(source, dict) or set(source) != set(keys):
                raise BackendError("invalid_input")
            if any(not isinstance(source[key], str) or not source[key] or len(source[key].encode()) > 512
                   for key in keys[:6]):
                raise BackendError("invalid_input")
            if any(type(source[key]) is not int or not 0 <= source[key] < 2**64 for key in keys[6:]):
                raise BackendError("invalid_input")
            source = {key: source[key] for key in keys}
        result = await self._request({"kind": "read_exact", "query": {"kind": "source_text", "field":field,
            "reference": {"stable_key": reference, "revision_ref": revision}, "range": byte_range,
            "expected_data_identity": data_identity, "expected_source": source}})
        if result["kind"] == "conflict":
            return result
        if result["kind"] != "source_window" or result["page"]["field"] != field:
            raise BackendError("invalid_read_response")
        if result["page"]["state"]["effective_config_hash"] != self.config_hash:
            raise BackendError("inactive_configuration")
        return result

    async def read_record_window(self, reference, revision, field=None, byte_range=None, data_identity=None, selection=None):
        # An omitted expected revision asks Native to bind a typed public ID to canonical-current.
        values = (reference,) if revision is None else (reference, revision)
        if any(not isinstance(value, str) or not value or len(value.encode()) > 512
               or any(ord(char) < 32 for char in value) for value in values):
            raise BackendError("invalid_input")
        if (field is None) != (byte_range is None):
            raise BackendError("invalid_input")
        if field is not None:
            if not isinstance(field, dict) or field.get("kind") not in ("json", "text", "goal", "open_loop"):
                raise BackendError("invalid_input")
            keys = {"kind", "index"} if field["kind"] == "open_loop" else {"kind"}
            if set(field) != keys or "index" in keys and (type(field["index"]) is not int or not 0 <= field["index"] < 2**32):
                raise BackendError("invalid_input")
            field = {key: field[key] for key in ("kind", "index") if key in field}
            max_length = RECORD_DETAIL_LIMIT if field["kind"] == "json" else 8192
            if (not isinstance(byte_range, dict) or set(byte_range) != {"offset", "length"}
                or type(byte_range["offset"]) is not int or not 0 <= byte_range["offset"] < 2**64 - (max_length + 1)
                or type(byte_range["length"]) is not int or not 4 <= byte_range["length"] <= max_length):
                raise BackendError("invalid_input")
            byte_range = {key: byte_range[key] for key in ("offset", "length")}
        _, data_identity = _read_boundary(None, data_identity)
        if selection is not None:
            keys = ("object_kind", "object_ref", "revision_ref", "source_event_seq")
            if (not isinstance(selection, dict) or set(selection) != set(keys)
                or any(not isinstance(selection[key], str) or not 0 < len(selection[key].encode()) <= 512 for key in keys[:3])
                or type(selection["source_event_seq"]) is not int or not 0 <= selection["source_event_seq"] < 2**64):
                raise BackendError("invalid_input")
            selection = {key: selection[key] for key in keys}
        result = await self._request({"kind": "read_exact", "query": {"kind": "record",
            "reference": {"stable_key": reference, "revision_ref": revision}, "field": field, "range": byte_range,
            "expected_data_identity": data_identity, "expected_selection": selection}})
        if result["kind"] == "conflict":
            return result
        if result["kind"] != "record_window":
            raise BackendError("invalid_read_response")
        if result["page"]["state"]["effective_config_hash"] != self.config_hash:
            raise BackendError("inactive_configuration")
        return result

    async def read_batch(self, items, expected_frontier=None, expected_data_identity=None):
        """Closed metadata only; no content, search, action or raw native command."""
        frontier, identity = _read_boundary(expected_frontier, expected_data_identity)
        if not isinstance(items, list) or not 1 <= len(items) <= 8:
            raise BackendError("invalid_input")
        normalized, total_limit = [], 0
        for item in items:
            if not isinstance(item, dict):
                raise BackendError("invalid_input")
            kind = item.get("kind")
            if kind == "memories":
                if set(item) - {"kind", "query", "after", "limit"}:
                    raise BackendError("invalid_input")
                after = item.get("after")
                if after is not None and (not isinstance(after, str) or len(after.encode()) > 2048):
                    raise BackendError("invalid_input")
                value = {
                    "kind": kind,
                    "query": self._memory_query(item.get("query")),
                    "after": after,
                    "limit": item.get("limit", 32),
                }
            elif kind == "procedure_usages":
                if (set(item) != {"kind", "procedure_revision_id", "after", "limit"} or len(items) != 1
                    or frontier is None or identity is None or type(item["limit"]) is not int or not 1 <= item["limit"] <= 8
                    or (item["after"] is not None and not valid_procedure_usage_cursor(item["after"]))):
                    raise BackendError("invalid_input")
                revision = item["procedure_revision_id"]
                try:
                    parsed = uuid.UUID(revision) if isinstance(revision, str) else None
                except ValueError as error:
                    raise BackendError("invalid_input") from error
                if parsed is None or parsed.version != 7 or str(parsed) != revision:
                    raise BackendError("invalid_input")
                value = item
            elif kind == "references":
                if set(item) - {"kind", "reference", "after", "limit"}:
                    raise BackendError("invalid_input")
                reference, after = item.get("reference"), item.get("after")
                if (not isinstance(reference, dict) or set(reference) != {"stable_key", "revision_ref"}
                    or any(not isinstance(value, str) or not 0 < len(value.encode()) <= 512
                        or any(ord(char) < 32 or 127 <= ord(char) < 160 for char in value) for value in reference.values())):
                    raise BackendError("invalid_input")
                if after is not None and (frontier is None or identity is None or not isinstance(after, str)
                    or not 0 < len(after.encode()) <= 512 or any(ord(char) < 32 or 127 <= ord(char) < 160 for char in after)):
                    raise BackendError("invalid_input")
                value = {"kind":kind, "reference":{"stable_key":reference["stable_key"], "revision_ref":reference["revision_ref"]},
                    "after":after, "limit":item.get("limit", 32)}
            elif kind == "archive":
                if set(item) - {"kind", "query", "after", "limit"}:
                    raise BackendError("invalid_input")
                query, after = normalize_archive_query(item.get("query")), item.get("after")
                if after is not None:
                    if not isinstance(after, dict) or frontier is None or identity is None:
                        raise BackendError("invalid_input")
                    if query["kind"] == "revisions":
                        revision = after.get("revision")
                        if (set(after) != {"kind", "revision"} or after["kind"] != "revision" or not isinstance(revision, str)
                            or len(revision) != 64 or any(char not in "0123456789abcdef" for char in revision)):
                            raise BackendError("invalid_input")
                    else:
                        receipt, sequence = after.get("receipt"), after.get("sequence")
                        if (set(after) != {"kind", "sequence", "receipt"} or after["kind"] != "record"
                            or type(sequence) is not int or not 0 <= sequence < 2**64 or not isinstance(receipt, str)
                            or not receipt.startswith("src:") or len(receipt) != 68
                            or any(char not in "0123456789abcdef" for char in receipt[4:])):
                            raise BackendError("invalid_input")
                    after = ({"kind":"revision", "revision":after["revision"]} if query["kind"] == "revisions"
                             else {"kind":"record", "sequence":after["sequence"], "receipt":after["receipt"]})
                value = {"kind":kind, "query":query, "after":after, "limit":item.get("limit", 32)}
            elif kind == "session_episodes":
                if set(item) - {"kind", "session_id", "source_instance_id", "after", "limit", "descending"}:
                    raise BackendError("invalid_input")
                session_id = item.get("session_id")
                source_instance_id = item.get("source_instance_id")
                after = item.get("after")
                item_limit = item.get("limit", 32)
                descending = item.get("descending", False)
                if (
                    not _bounded_text(session_id, 512)
                    or (source_instance_id is not None and not _bounded_text(source_instance_id, 1024))
                    or (after is not None and (frontier is None or identity is None or not _bounded_text(after, 512)))
                    or type(item_limit) is not int
                    or not 1 <= item_limit <= 32
                    or type(descending) is not bool
                ):
                    raise BackendError("invalid_input")
                value = {
                    "kind": kind, "session_id": session_id, "source_instance_id": source_instance_id,
                    "after": after, "limit": item_limit, "descending": descending,
                }
            elif kind == "sources":
                if set(item) - {"kind", "query", "after", "limit"}:
                    raise BackendError("invalid_input")
                after = item.get("after")
                if after is not None:
                    if (not isinstance(after, str) or not 0 < len(after.encode()) <= 544
                        or any(ord(char) < 32 or 127 <= ord(char) < 160 for char in after)
                        or frontier is None or identity is None):
                        raise BackendError("invalid_input")
                value = {"kind":kind, "query":normalize_source_query(item.get("query")), "after":after, "limit":item.get("limit", 32)}
            elif kind == "scopes":
                if set(item) - {"kind", "query", "after", "limit"}:
                    raise BackendError("invalid_input")
                after = item.get("after")
                if after is not None:
                    if (not isinstance(after, str) or not 0 < len(after.encode()) <= 512
                        or any(ord(char) < 32 or 127 <= ord(char) < 160 for char in after)
                        or frontier is None or identity is None):
                        raise BackendError("invalid_input")
                value = {"kind":kind, "query":normalize_scope_query(item.get("query")), "after":after, "limit":item.get("limit", 32)}
            elif kind == "revisions":
                if set(item) - {"kind", "reference", "after", "limit"}:
                    raise BackendError("invalid_input")
                reference, after = item.get("reference"), item.get("after")
                if not isinstance(reference, dict) or set(reference) != {"stable_key", "revision_ref"}:
                    raise BackendError("invalid_input")
                if any(not isinstance(value, str) or not 0 < len(value.encode()) <= 512
                       or any(ord(char) < 32 for char in value) for value in reference.values()):
                    raise BackendError("invalid_input")
                if after is not None:
                    if not isinstance(after, dict) or set(after) != {"source_event_seq", "row_id"}:
                        raise BackendError("invalid_input")
                    if type(after["source_event_seq"]) is not int or not 0 < after["source_event_seq"] < 2**64:
                        raise BackendError("invalid_input")
                    key = after["row_id"]
                    if not isinstance(key, str) or not 0 < len(key.encode()) <= 512 or any(ord(char) < 32 for char in key):
                        raise BackendError("invalid_input")
                    if frontier is None or identity is None:
                        raise BackendError("invalid_input")
                value = {"kind":kind, "reference":reference, "after":after, "limit":item.get("limit", 32)}
            elif kind in ("work", "review"):
                if set(item) - {"kind", "query"}:
                    raise BackendError("invalid_input")
                value = {"kind": kind, "query": self._overview_query(item.get("query", {}))}
            elif kind == "jobs":
                if set(item) - {"kind", "after", "job_id", "limit"}:
                    raise BackendError("invalid_input")
                jobs = self._jobs_query({key: value for key, value in item.items() if key != "kind"})
                value = {"kind": kind, **{key: jobs[key] for key in ("after", "job_id", "limit")}}
            else:
                raise BackendError("invalid_input")
            limit = value["query"]["limit"] if kind in ("work", "review") else value["limit"]
            if type(limit) is not int or not 1 <= limit <= 64:
                raise BackendError("invalid_input")
            total_limit += limit
            normalized.append(value)
        if total_limit > 64:
            raise BackendError("invalid_input")
        result = await self._request({"kind": "read_batch", "query": {
            "expected_frontier": frontier, "expected_data_identity": identity, "items": normalized,
        }})
        if result["kind"] == "conflict":
            return result
        if result["kind"] != "metadata_batch":
            raise BackendError("invalid_read_response")
        if result["page"]["state"]["effective_config_hash"] != self.config_hash:
            raise BackendError("inactive_configuration")
        return result

    @staticmethod
    def _overview_query(query):
        if not isinstance(query, dict) or set(query) - {
            "selection", "include_global", "time_range", "limit"
        }:
            raise BackendError("invalid_input")
        include_global = query.get("include_global", False)
        limit = query.get("limit", 8)
        if type(include_global) is not bool or type(limit) is not int or not 1 <= limit <= 64:
            raise BackendError("invalid_input")
        return {
            "selection": normalize_scope(query.get("selection", {"kind": "all"})),
            "include_global": include_global,
            "time_range": normalize_time_range(query.get("time_range")),
            "limit": limit,
        }

    async def observations(self, after=None, expected_frontier=None, *, automatic=False):
        result = await self._request({
            "kind": "review_records", "automatic": automatic, "expected_frontier": expected_frontier,
            "after": after, "limit": 8 if automatic else 32,
        })
        if result["kind"] not in ("review_records", "conflict"):
            raise BackendError("invalid_read_response")
        return result

    async def proposal_review(self, proposal_id, revision, frontier, expected_digest=None, *, edit=None):
        request = {
            "kind": "proposal_review", "proposal_id": proposal_id, "expected_revision_id": revision,
            "expected_frontier": frontier, "expected_digest": expected_digest,
        }
        if edit is not None:
            request.update(edit)
        result = await self._request(request)
        if result["kind"] not in ("conflict", "proposal_review"):
            raise BackendError("invalid_read_response")
        if result["kind"] == "proposal_review":
            try:
                review, restricted = result["review"], result["restricted_proposal"]
                record = review["proposal"] if review is not None else restricted
                revision_field = "proposal_revision_id" if review is not None else "current_revision_id"
                if record is not None and (record["proposal_id"] != proposal_id or record[revision_field] != revision):
                    raise BackendError("invalid_read_response")
                if (result["stable_key"] is None) != (record is None):
                    raise BackendError("invalid_read_response")
            except (KeyError, TypeError) as error:
                raise BackendError("invalid_read_response") from error
        return result

    async def web_creation_scope_available(self, scope, frontier):
        result = await self._request({"kind": "web_creation_scope", "scope": scope, "expected_frontier": frontier})
        if result["kind"] != "proposal_creation_scope":
            raise BackendError("invalid_read_response")
        return result["available"]

    async def web_atom_authoring(self, request_id, target, *, frontier, content, kind=None):
        creation = "scope" in target
        intent = {**target, "kind": kind, "content": content} if creation else {**target, "content": content}
        action = {
            "operation": "act",
            "expected_frontier": frontier,
            "action": {"kind": "web_create_atom" if creation else "web_correct_atom", "intent": intent},
        }
        reply = await self._request(None, write=True, action=action, request_id=request_id)
        return proposal_action_result(reply)

    async def web_procedure_seed(self, request_id, *, frontier, intent):
        action = {
            "operation": "act",
            "expected_frontier": frontier,
            "action": {"kind": "web_create_procedure", "intent": intent},
        }
        reply = await self._request(None, write=True, action=action, request_id=request_id)
        return proposal_action_result(reply)

    async def web_negative_review_evidence(self, negative_evidence_id, frontier):
        result = await self._request({
            "kind": "web_negative_review_evidence",
            "negative_evidence_id": negative_evidence_id,
            "expected_frontier": frontier,
        })
        if result.get("kind") != "negative_review_evidence":
            raise BackendError("invalid_read_response")
        return result["review"]

    async def web_negative_action(self, request_id, negative, review, frontier, *, decision):
        target = {"negative_evidence_id": negative, "expected_review_revision_id": review}
        kind = "web_negative_revision" if decision is None else "web_negative_review"
        if decision is not None:
            target["decision"] = decision
        action = {"operation": "act", "expected_frontier": frontier, "action": {"kind": kind, **target}}
        reply = await self._request(None, write=True, action=action, request_id=request_id)
        return proposal_action_result(reply)

    async def web_procedure_suspend(self, request_id, revision, frontier):
        action = {
            "operation": "act",
            "expected_frontier": frontier,
            "action": {"kind": "web_procedure_suspend", "expected_revision_id": revision},
        }
        reply = await self._request(None, write=True, action=action, request_id=request_id)
        return proposal_action_result(reply)

    async def web_proposal_action(
        self, request_id, proposal, revision, frontier, digest, *, decision, edit=None, reauthorize=False,
        keep_core_atom=None,
    ):
        review = {"proposal_id": proposal, "expected_revision_id": revision, "expected_digest": digest}
        fields = {"review": review}
        if decision is not None:
            fields["decision"] = decision
        if edit is not None:
            fields.update(edit)
        if reauthorize:
            fields["reauthorize"] = True
        if keep_core_atom is not None:
            fields["keep_core_atom"] = keep_core_atom
        kind = "web_accept" if decision is None else "web_proposal_disposition"
        action = {"operation": "act", "expected_frontier": frontier, "action": {"kind": kind, **fields}}
        reply = await self._request(None, write=True, action=action, request_id=request_id)
        return proposal_action_result(reply)

    async def diagnostics(self):
        result = await self._request({"kind": "diagnostics"})
        if result.get("kind") != "diagnostics":
            raise BackendError("invalid_read_response")
        return result

    async def repository_access_overview(self, after=None, limit=32):
        if after is not None and not _valid_prefixed_id(after, "repo:"):
            raise BackendError("invalid_input")
        if type(limit) is not int or not 1 <= limit <= 64:
            raise BackendError("invalid_input")
        result = await self._request({"kind": "repository_access_overview", "after": after, "limit": limit})
        if result.get("kind") != "repository_access_overview":
            raise BackendError("invalid_read_response")
        return result

    async def forget_preview(self, target):
        result = await self._request({"kind": "forget_preview", "target": target})
        if result.get("kind") != "forget_preview":
            raise BackendError("invalid_read_response")
        return result

    async def repository_purge_preview(self, repository_id, expected_repository_revision):
        if (
            not _valid_prefixed_id(repository_id, "repo:")
            or type(expected_repository_revision) is not int
            or not 1 <= expected_repository_revision < 2**32
        ):
            raise BackendError("invalid_input")
        result = await self._request({
            "kind": "repository_purge_preview",
            "repository_id": repository_id,
            "expected_repository_revision": expected_repository_revision,
        })
        if result.get("kind") != "repository_purge_preview":
            raise BackendError("invalid_read_response")
        return result

    async def session_import_admin(self, request_id, session_id, action):
        if (
            not _valid_uuid7(request_id)
            or not _valid_wire_ref(session_id)
            or action not in ("queue_import", "revoke_access")
        ):
            raise BackendError("invalid_input")
        reply = await self._request(
            None,
            write=True,
            clear_fields=True,
            raw_command={"session_import_admin": {"session_id": session_id, "action": action}},
            request_id=request_id,
        )
        return reply["session_import_admin"]

    async def repository_access(
        self,
        request_id,
        expected_frontier,
        repository_id,
        expected_repository_revision,
        action,
        worktree_id=None,
        inventory_ref=None,
    ):
        if (
            not _valid_uuid7(request_id)
            or type(expected_frontier) is not int
            or not 0 <= expected_frontier < 2**64
            or not _valid_prefixed_id(repository_id, "repo:")
            or type(expected_repository_revision) is not int
            or not 1 <= expected_repository_revision < 2**32
            or action not in ("disable", "enable", "rescan")
        ):
            raise BackendError("invalid_input")
        if action == "disable" and (worktree_id is not None or inventory_ref is not None):
            raise BackendError("invalid_input")
        if action != "disable" and not _valid_prefixed_id(worktree_id, "wt:"):
            raise BackendError("invalid_input")
        if inventory_ref is not None and not _valid_uuid7(inventory_ref):
            raise BackendError("invalid_input")
        act = {
            "operation": "act",
            "expected_frontier": expected_frontier,
            "action": {
                "kind": "repository_access",
                "repository_id": repository_id,
                "expected_repository_revision": expected_repository_revision,
                "action": action,
                "worktree_id": worktree_id,
                "inventory_ref": inventory_ref,
            },
        }
        reply = await self._request(None, write=True, clear_fields=True, action=act, request_id=request_id)
        return proposal_action_result(reply)

    async def forget_object(
        self, request_id, expected_frontier, target, expected_revision_ids, expected_deletion_generation
    ):
        if (
            not _valid_uuid7(request_id)
            or type(expected_frontier) is not int
            or not 0 <= expected_frontier < 2**64
            or type(expected_deletion_generation) is not int
            or not 1 <= expected_deletion_generation < 2**64
            or not isinstance(expected_revision_ids, list)
            or not 1 <= len(expected_revision_ids) <= 256
            or not all(_valid_uuid7(rev) for rev in expected_revision_ids)
        ):
            raise BackendError("invalid_input")
        act = {
            "operation": "act",
            "expected_frontier": expected_frontier,
            "action": {
                "kind": "forget_object",
                "target": target,
                "expected_revision_ids": expected_revision_ids,
                "expected_deletion_generation": expected_deletion_generation,
            },
        }
        reply = await self._request(None, write=True, clear_fields=True, action=act, request_id=request_id)
        return proposal_action_result(reply)

    async def wake_memory(self, request_id, expected_frontier, target):
        if (
            not _valid_uuid7(request_id)
            or type(expected_frontier) is not int
            or not 0 <= expected_frontier < 2**64
        ):
            raise BackendError("invalid_input")
        act = {
            "operation": "act",
            "expected_frontier": expected_frontier,
            "action": {"kind": "web_wake_memory", "target": target},
        }
        reply = await self._request(None, write=True, action=act, request_id=request_id)
        return proposal_action_result(reply)

    async def purge_repository(
        self,
        request_id,
        expected_frontier,
        repository_id,
        repository_confirmation,
        expected_repository_revision,
        expected_deletion_generation,
    ):
        if (
            not _valid_uuid7(request_id)
            or type(expected_frontier) is not int
            or not 0 <= expected_frontier < 2**64
            or not _valid_prefixed_id(repository_id, "repo:")
            or repository_confirmation != repository_id
            or type(expected_repository_revision) is not int
            or not 1 <= expected_repository_revision < 2**32
            or type(expected_deletion_generation) is not int
            or not 1 <= expected_deletion_generation < 2**64
        ):
            raise BackendError("invalid_input")
        act = {
            "operation": "act",
            "expected_frontier": expected_frontier,
            "action": {
                "kind": "purge_repository",
                "repository_id": repository_id,
                "repository_confirmation": repository_confirmation,
                "expected_repository_revision": expected_repository_revision,
                "expected_deletion_generation": expected_deletion_generation,
            },
        }
        reply = await self._request(None, write=True, clear_fields=True, action=act, request_id=request_id)
        return proposal_action_result(reply)

    async def maintenance_job(self, request_id, expected_frontier, kind, backup_job_id=None):
        if (
            not _valid_uuid7(request_id)
            or type(expected_frontier) is not int
            or not 0 <= expected_frontier < 2**64
            or kind not in ("create_backup", "verify_backup", "collect_garbage")
        ):
            raise BackendError("invalid_input")
        if kind == "verify_backup":
            if not _valid_uuid7(backup_job_id):
                raise BackendError("invalid_input")
            action_body = {"kind": "verify_backup", "backup_job_id": backup_job_id}
        else:
            if backup_job_id is not None:
                raise BackendError("invalid_input")
            action_body = {"kind": kind}
        act = {"operation": "act", "expected_frontier": expected_frontier, "action": action_body}
        reply = await self._request(None, write=True, action=act, request_id=request_id)
        return proposal_action_result(reply)

    async def config_read(self):
        reply = await self._request(None, raw_command="config_read")
        return reply["config_document"]

    async def config_write(self, request_id, source, expected_file_hash):
        if (
            not _valid_uuid7(request_id)
            or not isinstance(source, str)
            or len(source.encode("utf-8")) > 128 * 1024
            or not isinstance(expected_file_hash, str)
            or len(expected_file_hash) != 64
        ):
            raise BackendError("invalid_input")
        reply = await self._request(
            None,
            write=True,
            raw_command={"config_write": {"source": source, "expected_file_hash": expected_file_hash}},
            request_id=request_id,
        )
        result = reply["config_reload"]
        self._sync_applied_config(result)
        return result

    async def config_reload(self, request_id):
        if not _valid_uuid7(request_id):
            raise BackendError("invalid_input")
        reply = await self._request(
            None, write=True, clear_fields=True, raw_command="config_reload", request_id=request_id,
        )
        result = reply["config_reload"]
        self._sync_applied_config(result)
        return result

    def _sync_applied_config(self, result):
        self._invalidate_health(clear_fields=True)
        if result.get("outcome") in ("applied", "restart_required"):
            active = result.get("active_hash")
            if isinstance(active, (bytes, bytearray, list)) and len(active) == 32:
                self.config_hash = bytes(active).hex()

    async def export_objects(self, selections):
        if not isinstance(selections, list) or not 1 <= len(selections) <= 64:
            raise BackendError("invalid_input")
        clean = []
        for item in selections:
            if not isinstance(item, dict) or set(item) - {"object_ref", "expected_revision_ref"}:
                raise BackendError("invalid_input")
            obj_ref = item.get("object_ref")
            rev_ref = item.get("expected_revision_ref")
            if not _valid_wire_ref(obj_ref) or (rev_ref is not None and not _valid_wire_ref(rev_ref)):
                raise BackendError("invalid_input")
            clean.append({"object_ref": obj_ref, "expected_revision_ref": rev_ref})
        reply = await self._request(
            None,
            write=True,
            action={"operation": "export", "selections": clean},
            timeout=35.0,
        )
        if reply.get("kind") != "export":
            raise BackendError("invalid_action_response")
        return reply["result"]

    async def export_download(self, export_id, file_name=None, offset=0, length=65_536):
        if (
            not isinstance(export_id, str)
            or not export_id.startswith("export-")
            or not _valid_uuid7(export_id[7:])
            or type(offset) is not int
            or offset < 0
            or type(length) is not int
            or not 1 <= length <= 262_144
        ):
            raise BackendError("invalid_input")
        result = await self._request({
            "kind": "export_download",
            "export_id": export_id,
            "file_name": file_name,
            "offset": offset,
            "length": length,
        })
        if result.get("kind") != "export_download":
            raise BackendError("invalid_read_response")
        return result["result"]

    async def run_registered_host_canary(self, host_id):
        if not isinstance(host_id, str) or host_id not in REGISTERED_HOST_IDS:
            raise BackendError("invalid_input")
        reply = await self._request(
            None,
            write=True,
            raw_command={"run_registered_host_canary": {"host_id": host_id}},
            timeout=35.0,
        )
        return reply["host_canary"]

    async def trigger_deep_dream(self, repository_id=None, *, request_id=None):
        if repository_id is not None and not _valid_prefixed_id(repository_id, "repo:"):
            raise BackendError("invalid_input")
        if request_id is not None and not _valid_uuid7(request_id):
            raise BackendError("invalid_input")
        reply = await self._request(
            None,
            write=True,
            raw_command={"trigger_deep_dream": {"repository_id": repository_id}},
            request_id=request_id,
        )
        result = reply.get("deep_dream_triggered") if isinstance(reply, dict) else None
        valid_statuses = ("queued", "already_active", "no_eligible_repositories", "llm_unavailable")
        if (
            not isinstance(result, dict)
            or result.get("status") not in valid_statuses
            or not isinstance(result.get("queued_job_ids"), list)
            or not all(_valid_uuid7(job_id) for job_id in result["queued_job_ids"])
            or type(result.get("skipped_repositories")) is not int
            or result["skipped_repositories"] < 0
        ):
            raise BackendError("invalid_action_response")
        return {
            "status": result["status"],
            "queued_job_ids": result["queued_job_ids"],
            "skipped_repositories": result["skipped_repositories"],
        }

    @staticmethod
    async def _send_frame(writer, value, maximum):
        raw = _encode(value)
        if not 0 < len(raw) <= maximum:
            raise BackendError("frame_too_large", keep_channel=True)
        writer.write(struct.pack("!I", len(raw)) + raw)
        await writer.drain()

    @staticmethod
    async def _receive_frame(reader, maximum):
        size = struct.unpack("!I", await reader.readexactly(4))[0]
        if not 0 < size <= maximum:
            raise BackendError("invalid_frame")
        return _decode(await reader.readexactly(size))

    async def _acquire_channel(self):
        self._ensure_pool()
        return await self._idle_queue.get()

    def _release_channel(self, channel):
        if self._idle_queue is not None:
            self._idle_queue.put_nowait(channel)

    async def _ensure_connected(self, channel):
        if channel.writer is not None and channel.reader is not None:
            if channel.reader.at_eof() or channel.writer.is_closing():
                channel.close()
            else:
                return True
        before = _private_socket(self.path)
        reader, writer = await asyncio.open_unix_connection(str(self.path), limit=16_384)
        try:
            verify_peer(writer.get_extra_info("socket"))
            if before != _private_socket(self.path):
                raise BackendError("socket_changed")
            maximum = MAX_FRAME
            await self._send_frame(
                writer,
                {
                    "kind": "handshake",
                    "body": {
                        "protocol_version": 1,
                        "client_kind": "web",
                        "build_id": self.build_id,
                        "max_frame": maximum,
                    },
                },
                maximum,
            )
            ack = await self._receive_frame(reader, maximum)
            body = ack.get("body", {})
            if (
                ack.get("kind") != "handshake_ack"
                or body.get("protocol_version") != 1
                or body.get("build_id") != self.build_id
                or type(body.get("max_frame")) is not int
                or not 0 < body["max_frame"] <= maximum
            ):
                raise BackendError("version_mismatch")
            channel.reader = reader
            channel.writer = writer
            channel.max_frame = body["max_frame"]
            return False
        except BaseException:
            writer.transport.abort()
            raise

    async def _call(self, channel, command, identity=None):
        identity = _request_id() if identity is None else identity
        await self._send_frame(
            channel.writer,
            {"kind": "command", "body": {"request_id": identity, "command": command}},
            channel.max_frame,
        )
        for _ in range(32):
            response = await self._receive_frame(channel.reader, channel.max_frame)
            if response.get("kind") == "notification":
                continue
            body = response.get("body", {})
            if body.get("request_id") != identity:
                raise BackendError("response_mismatch")
            if response.get("kind") == "error":
                raise BackendError(body.get("code", "backend_rejected"), keep_channel=True)
            if response.get("kind") != "response":
                raise BackendError("invalid_frame")
            return body["response"]
        raise BackendError("notification_budget")

    async def _health_ok(self, channel, *, force=False, raw_command=None):
        now = time.monotonic()
        if (
            not force
            and raw_command != "config_reload"
            and self._health_cache is not None
            and (now - self._health_at) < HEALTH_CACHE_TTL
        ):
            return self._health_cache
        health = (await self._call(channel, "health"))["health"]
        self._health_cache = health
        self._health_at = time.monotonic()
        return health

    def _validate_health(self, health, raw_command=None):
        if health.get("mode") == "maintenance":
            raise BackendError("maintenance_mode", keep_channel=True)
        if (
            health.get("mode") != "normal"
            or (raw_command != "config_reload" and health.get("effective_config_hash") != self.config_hash)
        ):
            raise BackendError("inactive_configuration", keep_channel=True)

    async def _dispatch(self, channel, read, *, action=None, request_id=None, raw_command=None):
        if raw_command is not None:
            return await self._call(channel, raw_command, request_id)
        if action is not None:
            return (await self._call(channel, {"human_governance": action}, request_id))["human_governance"]
        response = await self._call(channel, {"human_governance": {"operation": "read", "request": read}})
        result = response["human_governance"]
        if result.get("kind") not in _VALID_READ_KINDS:
            raise BackendError("invalid_read_response")
        return result

    async def _checked_health(self, channel, *, force_fresh, raw_command):
        for attempt in range(2):
            reused = await self._ensure_connected(channel)
            try:
                return await self._health_ok(channel, force=force_fresh or not reused, raw_command=raw_command)
            except BackendError as error:
                if error.keep_channel:
                    raise
                channel.close()
                if not reused or attempt == 1:
                    raise
            except (OSError, asyncio.IncompleteReadError):
                channel.close()
                if not reused or attempt == 1:
                    raise
            except BaseException:
                channel.close()
                raise

    def _schedule_graceful_drain(self, channel, inflight_task):
        async def _drain():
            try:
                await asyncio.wait_for(inflight_task, GRACEFUL_DRAIN_SECONDS)
            except BaseException:
                inflight_task.cancel()
                channel.close()
                try:
                    await inflight_task
                except BaseException:
                    pass
            finally:
                self._release_channel(channel)

        drain_task = asyncio.create_task(_drain())
        self._drain_tasks.add(drain_task)
        drain_task.add_done_callback(self._drain_tasks.discard)

    async def _request(
        self, read, *, write=False, clear_fields=False, action=None, request_id=None, raw_command=None, timeout=8.5,
    ):
        pure_health = read is None and action is None and raw_command is None
        self._ensure_pool()

        async def run_on_channel():
            channel = await self._acquire_channel()
            requeue = True
            try:
                health = await self._checked_health(
                    channel,
                    force_fresh=pure_health or raw_command == "config_reload",
                    raw_command=raw_command,
                )
                if pure_health:
                    return health
                self._validate_health(health, raw_command=raw_command)
                if write or raw_command is not None:
                    result = await self._dispatch(
                        channel, read, action=action, request_id=request_id, raw_command=raw_command,
                    )
                    if clear_fields or raw_command == "config_reload":
                        self._invalidate_health(clear_fields=True)
                    return result
                inflight = asyncio.create_task(
                    self._dispatch(channel, read, action=action, request_id=request_id, raw_command=raw_command)
                )
                try:
                    return await asyncio.shield(inflight)
                except asyncio.CancelledError:
                    requeue = False
                    self._schedule_graceful_drain(channel, inflight)
                    raise
            except BackendError as error:
                if error.code in ("inactive_configuration", "maintenance_mode"):
                    self._invalidate_health(clear_fields=True)
                if not error.keep_channel:
                    channel.close()
                raise
            except BaseException:
                if requeue:
                    channel.close()
                raise
            finally:
                if requeue:
                    self._release_channel(channel)

        async def run_once():
            if write:
                async with self._write_lock:
                    return await run_on_channel()
            return await run_on_channel()

        async def run_with_retry():
            max_attempts = 1 if write else 2
            for attempt in range(max_attempts):
                try:
                    return await run_once()
                except BackendError as error:
                    if error.keep_channel or error.code in _NON_RETRYABLE_CODES or attempt + 1 >= max_attempts:
                        raise
                except (OSError, asyncio.IncompleteReadError):
                    if attempt + 1 >= max_attempts:
                        raise

        try:
            return await asyncio.wait_for(run_with_retry(), timeout)
        except BackendError:
            raise
        except (
            OSError,
            ValueError,
            KeyError,
            TypeError,
            asyncio.IncompleteReadError,
            TimeoutError,
        ) as error:
            raise BackendError() from error


def proposal_action_result(reply):
    if reply.get("kind") != "action" or reply["result"].get("status") not in (
        "applied", "no_delta", "conflict", "unavailable", "unknown",
    ):
        raise BackendError("invalid_action_response")
    return reply["result"]
