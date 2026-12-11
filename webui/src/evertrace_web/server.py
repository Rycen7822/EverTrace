"""One foreground Python HTTP/presentation worker; no daemon state or DB access."""

import asyncio
from datetime import datetime
import hmac
import json
from pathlib import Path
import re
import secrets
import socket
import time

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from markupsafe import Markup, escape
from starlette.requests import ClientDisconnect, Request
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
import uvicorn
import orjson
from uvicorn.protocols.http.h11_impl import H11Protocol

from .backend import (
    Backend, BackendError, _decode, _request_id, _valid_prefixed_id, _valid_uuid7 as _uuid7,
    normalize_source_query, parse_frontier, valid_hex64, valid_procedure_usage_cursor,
)
from .jobs import present_job_status, read_job, read_jobs
from .review import core_review_atom_refs, draft_changes, read_base_comparison, read_core_review_pair, review_item
from .usage import USAGE_DETAIL_KINDS, read_procedure_detail, read_usage_detail
from .content import DETAIL_KINDS, NATIVE_DETAIL_KINDS, read_record_content, read_record_detail, read_source_content
from .sources import (
    _human_size, read_revisions, read_session_episodes, read_source_archive,
    read_source_catalog, read_source_detail, read_source_links,
)
from .scopes import read_scopes
from .memories import (
    _body as _memory_preview_body, _readable_label, clear_fields_cache,
    read_cached_exact_fields, read_memories, read_overview,
)
from .search import (
    CONTEXT_FIELD_HINTS, CONTEXT_FIELDS, CURSOR_BYTES,
    DEFAULTS as SEARCH_DEFAULTS, OPTIONS as SEARCH_OPTIONS, read_search,
)
from .system import read_system_overview, submit_host_check, submit_repository_access, submit_session_import_admin
from .configuration import precheck_toml_draft, submit_config_reload, submit_config_write
from .maintenance import (
    read_forget_preview, read_purge_preview, submit_forget_object,
    submit_maintenance_job, submit_purge_repository, submit_wake_memory,
)
from .exports import open_export_download, submit_export

ROOT = Path(__file__).resolve().parent
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
    "img-src 'self'; connect-src 'self'; base-uri 'none'; object-src 'none'; "
    "frame-ancestors 'none'; form-action 'none'"
)
SECURITY = {
    "Content-Security-Policy": CSP,
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}
STATIC = {
    "/styles.css": ("styles.css", "text/css"),
    "/app.js": ("app.js", "text/javascript"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}


class BoundedHTTP(H11Protocol):
    """Apply limits before ASGI starts, including an incomplete HTTP header, while allowing loopback keep-alive."""

    def _arm_request_deadline(self):
        if getattr(self, "web_deadline", None) is not None:
            self.web_deadline.cancel()
        if self.transport is not None:
            self.web_deadline = self.loop.call_later(10, self.transport.close)

    def _cancel_request_deadline(self):
        if getattr(self, "web_deadline", None) is not None:
            self.web_deadline.cancel()
            self.web_deadline = None

    def connection_made(self, transport):
        self.transport = transport
        self.web_deadline = None
        if len(self.connections) >= 16:
            transport.close()
            return
        super().connection_made(transport)
        self._arm_request_deadline()

    def data_received(self, data):
        if getattr(self, "web_deadline", None) is None:
            self._arm_request_deadline()
        super().data_received(data)

    def on_response_complete(self):
        self._cancel_request_deadline()
        super().on_response_complete()

    def connection_lost(self, exc):
        self._cancel_request_deadline()
        super().connection_lost(exc)


class App:
    def __init__(self, backend, host):
        self.backend = backend
        self.host = host
        self.origin = f"http://{host}"
        port = host.rsplit(":", 1)[1]
        self.allowed_hosts = {host, f"localhost:{port}"}
        self.cookie = f"evertrace_web_{port}"
        self.session = None
        self.templates = Environment(
            loader=FileSystemLoader(str(ROOT / "templates")),
            autoescape=select_autoescape(("html",)),
            undefined=StrictUndefined,
            cache_size=64,
            auto_reload=False,
        )
        self.templates.filters["pretty"] = lambda value: orjson.dumps(
            value, option=orjson.OPT_INDENT_2
        ).decode()
        self.templates.filters["field_value"] = display_field_value
        self.templates.filters["local_time"] = _format_local_time
        self.templates.filters["uuid7_time"] = _format_uuid7_time
        self.templates.filters["episode_time_range"] = _format_episode_time_range
        self.templates.filters["short_ref"] = _shorten_ref
        self.templates.filters["human_jsonl"] = _human_jsonl
        self.templates.filters["human_bytes"] = _human_size
        self.templates.filters["human_delta_label"] = lambda value: _readable_label(value) or ""
        self.templates.filters["human_validity"] = _format_validity_interval
        self.templates.filters["human_applicability"] = _format_human_applicability
        self.templates.filters["zh_enum"] = _translate_enum
        self.templates.filters["human_review_reason"] = _format_review_reason
        self.templates.filters["human_prose"] = _format_human_prose
        self.templates.filters["human_omission_category"] = _human_omission_category
        self.templates.filters["human_omission_reason"] = _human_omission_reason
        self.templates.filters["clean_search_hit"] = _clean_search_hit
        self.templates.filters["wbr_snake"] = _wbr_snake
        self.templates.globals["memory_layer"] = _memory_layer
        self.templates.globals["job_status"] = present_job_status

    def authenticated(self, request, touch=False):
        current = self.session
        if current is None:
            return False
        now = time.monotonic()
        if now - current["started"] >= 8 * 3600 or now - current["seen"] >= 15 * 60:
            self.session = None
            clear_fields_cache()
            return False
        cookies = [
            part.strip().partition("=")[2]
            for part in request.headers.get("cookie", "").split(";")
            if part.strip().partition("=")[0] == self.cookie
        ]
        if len(cookies) != 1 or not hmac.compare_digest(cookies[0], current["token"]):
            return False
        if touch:
            current["seen"] = now
        return True

    async def _enrich_observation_previews(self, records):
        sem = asyncio.Semaphore(4)

        async def enrich_one(row):
            item = dict(row)
            if row.get("object_kind") != "revision_proposal_revision" or not row.get("current_revision_id"):
                return item
            try:
                async with sem:
                    page = await read_cached_exact_fields(self.backend, row["current_revision_id"])
                if page and page.get("content_state") == "ready" and isinstance(page.get("fields"), dict):
                    preview, _ = _memory_preview_body(
                        "revision_proposal_revision", page["fields"], not page.get("fields_complete", True)
                    )
                    item["reading_preview"] = preview
            except (BackendError, KeyError, TypeError, ValueError):
                pass
            return item

        return list(await asyncio.gather(*(enrich_one(row) for row in records)))

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return
        messages = asyncio.Queue(maxsize=1)
        disconnected = asyncio.Event()
        loop = asyncio.get_running_loop()
        slow_route = scope.get("path") in ("/api/export", "/api/export-download", "/api/host-check")
        deadline = loop.time() + (36 if slow_route else 9)
        started = False

        async def incoming():
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    disconnected.set()
                    return
                await messages.put(message)

        async def sending(message):
            nonlocal started
            if message["type"] == "http.response.start":
                # Rendering can finish after the deadline before the event loop runs the timer.
                if loop.time() >= deadline:
                    raise TimeoutError
                started = True
            await send(message)

        async def respond():
            request = Request(scope, receive=messages.get)
            try:
                response = await self.handle(request)
            except (ValueError, TypeError, KeyError, BackendError, ClientDisconnect):
                response = JSONResponse({"error": "invalid_request"}, status_code=400)
            for key, value in SECURITY.items():
                response.headers[key] = value
            await response(scope, messages.get, sending)

        reader = asyncio.create_task(incoming())
        operation = asyncio.create_task(respond())
        peer = asyncio.create_task(disconnected.wait())
        expired = False
        try:
            async with asyncio.timeout_at(deadline):
                done, _ = await asyncio.wait((operation, reader, peer), return_when=asyncio.FIRST_COMPLETED)
                if operation in done:
                    await operation
                elif reader in done:
                    reader.result()
        except TimeoutError:
            expired = True
        finally:
            for task in (operation, reader, peer):
                task.cancel()
            await asyncio.gather(operation, reader, peer, return_exceptions=True)
        if expired and not started:
            response = JSONResponse({"error": "read_deadline"}, status_code=504, headers=SECURITY)
            await response(scope, receive, send)

    async def handle(self, request):
        raw = request.scope["headers"]
        sensitive = {
            b"host",
            b"origin",
            b"cookie",
            b"x-evertrace-web",
            b"x-evertrace-csrf",
            b"content-length",
            b"transfer-encoding",
        }
        if (
            len(raw) > 32
            or sum(len(key) + len(value) + 4 for key, value in raw) > 16_384
            or any(sum(key.lower() == name for key, _ in raw) > 1 for name in sensitive)
        ):
            return JSONResponse({"error": "invalid_headers"}, status_code=400)
        req_host = request.headers.get("host")
        req_origin = request.headers.get("origin")
        if (
            req_host not in self.allowed_hosts
            or (req_origin is not None and req_origin != f"http://{req_host}")
        ):
            return JSONResponse({"error": "wrong_origin"}, status_code=403)
        if request.method not in ("GET", "POST"):
            return Response(status_code=405)
        path = request.url.path
        if request.method == "GET" and path == "/":
            return HTMLResponse(self.templates.get_template("index.html").render(
                search_options=SEARCH_OPTIONS,
                search_defaults=SEARCH_DEFAULTS,
                search_context_fields=CONTEXT_FIELDS,
                search_context_field_hints=CONTEXT_FIELD_HINTS,
            ))
        if request.method == "GET" and path in STATIC:
            relative, content_type = STATIC[path]
            file = ROOT / "static" / relative
            if (
                file.is_symlink()
                or not file.resolve().is_relative_to((ROOT / "static").resolve())
                or not file.is_file()
            ):
                return Response(status_code=404)
            return FileResponse(file, media_type=content_type, headers={"Cache-Control": "no-cache"})
        if not path.startswith("/api/"):
            return Response(status_code=404)
        if request.headers.get("x-evertrace-web") != "1":
            return JSONResponse({"error": "web_header_required"}, status_code=403)
        expected_method = {
            "/api/session": "GET",
            "/api/status": "GET",
            "/api/logout": "POST",
            "/api/read": "POST",
            "/api/search": "POST",
            "/api/proposal-accept": "POST",
            "/api/proposal-disposition": "POST",
            "/api/negative-revision": "POST",
            "/api/negative-review": "POST",
            "/api/procedure-suspend": "POST",
            "/api/proposal-correction": "POST",
            "/api/proposal-creation": "POST",
            "/api/session-import-admin": "POST",
            "/api/repository-access": "POST",
            "/api/forget-object": "POST",
            "/api/wake-memory": "POST",
            "/api/purge-repository": "POST",
            "/api/maintenance-job": "POST",
            "/api/config-precheck": "POST",
            "/api/config-write": "POST",
            "/api/config-reload": "POST",
            "/api/export": "POST",
            "/api/export-download": "POST",
            "/api/host-check": "POST",
            "/api/trigger-deep-dream": "POST",
        }.get(path)
        if expected_method is None:
            return Response(status_code=404)
        if request.method != expected_method:
            return Response(status_code=405)
        payload = None
        if request.method == "POST":
            if (
                req_origin != f"http://{req_host}"
                or request.headers.get("content-type") != "application/json"
            ):
                return JSONResponse({"error": "invalid_post"}, status_code=403)
            ordinary_limit = 8 * 1024
            body_limit = ordinary_limit
            if path == "/api/search":
                body_limit = CURSOR_BYTES + 16 * 1024
            elif path in ("/api/config-write", "/api/config-precheck"):
                body_limit = 192 * 1024
            elif path == "/api/export":
                body_limit = 64 * 1024
            elif path in ("/api/proposal-creation", "/api/proposal-correction", "/api/proposal-accept", "/api/read"):
                # A valid 16 KiB Atom plus JSON escapes and form coordinates can exceed 8 KiB.
                body_limit = 128 * 1024
            body = bytearray()
            async for chunk in request.stream():
                if len(body) + len(chunk) > body_limit:
                    return JSONResponse({"error": "body_too_large"}, status_code=413)
                body.extend(chunk)
            payload = _decode(bytes(body))
            if not isinstance(payload, dict):
                return JSONResponse({"error": "invalid_body"}, status_code=400)
            if len(body) > ordinary_limit and path not in ("/api/config-write", "/api/config-precheck", "/api/export", "/api/search") and (
                path == "/api/read" and payload.get("kind") not in ("proposal_atom_edit", "proposal_procedure_edit")
                or path == "/api/proposal-accept" and not (payload.keys() & PROPOSAL_EDIT_FIELDS.keys())
            ):
                return JSONResponse({"error": "body_too_large"}, status_code=413)
        if path == "/api/session":
            if not self.authenticated(request, touch=True):
                now = time.monotonic()
                if self.session is None or now - self.session["started"] >= 8 * 3600 or now - self.session["seen"] >= 15 * 60:
                    self.session = {
                        "token": secrets.token_hex(32),
                        "csrf": secrets.token_hex(32),
                        "started": now,
                        "seen": now,
                    }
                else:
                    self.session["seen"] = now
            response = JSONResponse({"csrf": self.session["csrf"]})
            response.set_cookie(
                self.cookie, self.session["token"], httponly=True, samesite="strict", path="/"
            )
            return response
        if not self.authenticated(request, touch=True):
            return JSONResponse({"error": "session_expired"}, status_code=401)
        current = self.session
        if request.method == "POST" and not hmac.compare_digest(
            request.headers.get("x-evertrace-csrf", ""), current["csrf"]
        ):
            return JSONResponse({"error": "csrf_required"}, status_code=403)
        if path == "/api/logout":
            if payload:
                return JSONResponse({"error": "invalid_body"}, status_code=400)
            self.session = None
            clear_fields_cache()
            response = JSONResponse({"closed": True})
            response.delete_cookie(self.cookie, httponly=True, samesite="strict", path="/")
            return response
        try:
            if path in ("/api/proposal-correction", "/api/proposal-creation"):
                creation = path == "/api/proposal-creation"
                fields = {"request_id", "frontier", "content"} | (
                    {"scope", "kind"} if creation else {"atom_id", "base_revision_id"}
                )
                if set(payload) != fields or not _uuid7(payload["request_id"]):
                    raise BackendError("invalid_input")
                kind = payload.get("kind")
                if creation:
                    _, scope = proposal_creation_scope(payload["scope"])
                    target = {"scope": scope}
                    if kind not in ("constraint", "claim", "procedure_seed"):
                        raise BackendError("invalid_input")
                else:
                    atom, revision = payload["atom_id"], payload["base_revision_id"]
                    if not isinstance(atom, str) or not atom.startswith("atom:") or not _uuid7(atom[5:]) or not _uuid7(revision):
                        raise BackendError("invalid_input")
                    target = {"atom_id": atom, "base_revision_id": revision}
                frontier = parse_frontier(payload["frontier"], positive=True)
                if creation and kind == "procedure_seed":
                    if scope.get("kind") != "repository":
                        raise BackendError("invalid_input")
                    intent = proposal_procedure_seed(scope["repository_instance_id"], payload["content"])
                    try:
                        data = await self.backend.web_procedure_seed(
                            payload["request_id"], frontier=frontier, intent=intent,
                        )
                    except BackendError:
                        data = {"status": "unknown"}
                else:
                    content = proposal_atom_edit(payload["content"])
                    try:
                        data = await self.backend.web_atom_authoring(
                            payload["request_id"], target, frontier=frontier, content=content, kind=kind,
                        )
                    except BackendError:
                        data = {"status": "unknown"}
            elif path in ("/api/negative-revision", "/api/negative-review"):
                fields = {"request_id", "negative_evidence_id", "review_revision", "frontier"}
                if path == "/api/negative-review":
                    fields.add("decision")
                if set(payload) != fields:
                    raise BackendError("invalid_input")
                negative, review = payload["negative_evidence_id"], payload["review_revision"]
                frontier, decision = parse_frontier(payload["frontier"], positive=True), payload.get("decision")
                if (
                    not _uuid7(payload["request_id"])
                    or not _uuid7(review)
                    or not isinstance(negative, str)
                    or not negative.startswith("pneg:")
                    or not _uuid7(negative[5:])
                    or ("decision" in fields and decision not in ("resolve_as_ineffective", "dismiss_attribution", "confirm_harm"))
                ):
                    raise BackendError("invalid_input")
                try:
                    data = await self.backend.web_negative_action(
                        payload["request_id"], negative, review, frontier, decision=decision,
                    )
                except BackendError:
                    data = {"status": "unknown"}
            elif path == "/api/procedure-suspend":
                if set(payload) != {"request_id", "revision", "frontier"} or not all(
                    _uuid7(payload[key]) for key in ("request_id", "revision")
                ):
                    raise BackendError("invalid_input")
                frontier = parse_frontier(payload["frontier"], positive=True)
                try:
                    data = await self.backend.web_procedure_suspend(
                        payload["request_id"], payload["revision"], frontier,
                    )
                except BackendError:
                    data = {"status": "unknown"}
            elif path in ("/api/proposal-accept", "/api/proposal-disposition"):
                fields = {"request_id", "proposal_id", "revision", "frontier", "review_digest"}
                disposition = path == "/api/proposal-disposition"
                if disposition:
                    fields.add("decision")
                edit_fields = payload.keys() & PROPOSAL_EDIT_FIELDS.keys() if not disposition else set()
                reauthorize = not disposition and payload.get("reauthorize") is True
                if reauthorize and not edit_fields:
                    fields.add("reauthorize")
                keep = payload.get("keep_core_atom")
                if not disposition and not edit_fields and not reauthorize and _uuid7(keep):
                    fields.add("keep_core_atom")
                if len(edit_fields) > 1 or set(payload) != fields | edit_fields or not _uuid7(payload["request_id"]):
                    raise BackendError("invalid_input")
                proposal, revision = proposal_coordinates(payload["proposal_id"], payload["revision"])
                frontier = parse_frontier(payload["frontier"], positive=True)
                digest = proposal_digest(payload["review_digest"])
                decision = proposal_disposition(payload["decision"]) if disposition else None
                edit = {key: PROPOSAL_EDIT_FIELDS[key](payload[key]) for key in edit_fields}
                try:
                    data = await self.backend.web_proposal_action(
                        payload["request_id"], proposal, revision, frontier, digest,
                        decision=decision, edit=edit, reauthorize=reauthorize, keep_core_atom=keep,
                    )
                except BackendError:
                    # No reply is not evidence of rollback, and must not trigger another write.
                    data = {"status": "unknown"}
            elif path == "/api/status":
                result = await self.backend.health()
                data = {"mode": result["mode"], "config_hash": result["effective_config_hash"]}
            elif path == "/api/search":
                data = await read_search(self.backend, self.templates, payload)
            elif path == "/api/session-import-admin":
                data = await _run_uncertain_on_transport(
                    submit_session_import_admin(self.backend, payload), payload.get("request_id")
                )
            elif path == "/api/repository-access":
                data = await _run_uncertain_on_transport(
                    submit_repository_access(self.backend, payload), payload.get("request_id")
                )
            elif path == "/api/forget-object":
                data = await _run_uncertain_on_transport(
                    submit_forget_object(self.backend, payload), payload.get("request_id")
                )
            elif path == "/api/wake-memory":
                data = await _run_uncertain_on_transport(
                    submit_wake_memory(self.backend, payload), payload.get("request_id")
                )
            elif path == "/api/purge-repository":
                data = await _run_uncertain_on_transport(
                    submit_purge_repository(self.backend, payload), payload.get("request_id")
                )
            elif path == "/api/maintenance-job":
                data = await _run_uncertain_on_transport(
                    submit_maintenance_job(self.backend, payload), payload.get("request_id")
                )
            elif path == "/api/config-precheck":
                data = precheck_toml_draft(payload)
            elif path == "/api/config-write":
                data = await _run_uncertain_on_transport(
                    submit_config_write(self.backend, payload), payload.get("request_id")
                )
            elif path == "/api/config-reload":
                data = await _run_uncertain_on_transport(
                    submit_config_reload(self.backend, payload), payload.get("request_id")
                )
            elif path == "/api/export":
                data = await submit_export(self.backend, payload)
            elif path == "/api/export-download":
                stream = await open_export_download(
                    self.backend,
                    payload,
                    session_active=lambda: self.session is current and self.authenticated(request),
                )
                if self.session is not current or not self.authenticated(request):
                    await stream["chunks"].aclose()
                    return JSONResponse({"error": "session_expired"}, status_code=401)
                headers = {
                    "Content-Disposition": f'attachment; filename="{stream["file_name"]}"',
                }
                if stream["total_bytes"] is not None:
                    headers["Content-Length"] = str(stream["total_bytes"])
                return StreamingResponse(
                    stream["chunks"],
                    media_type=stream["media_type"],
                    headers=headers,
                )
            elif path == "/api/host-check":
                data = await submit_host_check(self.backend, payload)
            elif path == "/api/trigger-deep-dream":
                if set(payload) - {"repository_id"}:
                    raise BackendError("invalid_input")
                repository_id = payload.get("repository_id")
                if repository_id is not None and not _valid_prefixed_id(repository_id, "repo:"):
                    raise BackendError("invalid_input")
                data = await _run_uncertain_on_transport(
                    self.backend.trigger_deep_dream(repository_id), None
                )
            elif path != "/api/read":
                return JSONResponse({"error": "read_unavailable"}, status_code=400)
            elif payload.get("kind") == "list" and not (
                set(payload) - {"kind", "query", "after", "expected_frontier"}
            ):
                after = payload.get("after")
                frontier = parse_frontier(payload.get("expected_frontier"), optional=True)
                if not valid_ref(after, optional=True):
                    return JSONResponse({"error": "invalid_read"}, status_code=400)
                result = await read_memories(self.backend, payload.get("query"), after, frontier)
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    empty = (
                        "所选范围不存在或当前不可用。"
                        if not result["scope_available"]
                        else "当前筛选条件下没有匹配记录，可尝试清空筛选条件。"
                        if result["total_count"]
                        else "当前范围暂无已沉淀的长期记忆（片段摘要请在「来源」或「最近」中查看，待确认提炼项会在「审核」中出现）。"
                    )
                    data = {
                        "html": self.templates.get_template("list.html").render(
                            items=result["items"], empty_message=empty
                        ),
                        "frontier": str(result["frontier"]),
                        "next_cursor": result["next_cursor"],
                        "count": len(result["items"]),
                        "degraded": result["status"] != "ready",
                        "query": present_memory_query(result["query"]),
                        "total_count": str(result["total_count"])
                        if result["total_count"] is not None
                        else None,
                        "matching_count": str(result["matching_count"])
                        if result["matching_count"] is not None
                        else None,
                        "scope_available": result["scope_available"],
                        "counts_complete": result["counts_complete"],
                        "unresolved_scope_count": str(result["unresolved_scope_count"]),
                    }
            elif payload.get("kind") == "overview" and not (
                set(payload) - {"kind", "query", "expected_frontier"}
            ):
                frontier = parse_frontier(payload.get("expected_frontier"), optional=True)
                result = await read_overview(self.backend, payload.get("query", {}), frontier)
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    page = result["page"]
                    data = {
                        "html": self.templates.get_template("overview.html").render(page=page),
                        "frontier": str(page["frontier"]),
                        "observed_at_us": str(page["observed_at_us"]),
                        "observed_label": _format_local_time(page["observed_at_us"], seconds=True),
                        "query": present_memory_query(page["query"]),
                        "scope_available": page["scope_available"],
                        "complete": page["complete"],
                    }
            elif payload.get("kind") == "jobs" and not (
                set(payload) - {"kind", "after", "expected_frontier"}
            ):
                after = payload.get("after")
                frontier = parse_frontier(payload.get("expected_frontier"), optional=True)
                if not valid_ref(after, optional=True):
                    return JSONResponse({"error": "invalid_read"}, 400)
                data = await read_jobs(self.backend, self.templates, after, frontier)
            elif payload.get("kind") == "inbox" and not (
                set(payload) - {"kind", "after", "expected_frontier", "view"}
            ):
                after = payload.get("after")
                frontier = parse_frontier(payload.get("expected_frontier"), optional=True)
                view = payload.get("view", "pending")
                if view not in ("pending", "automatic") or not valid_ref(after, optional=True):
                    return JSONResponse({"error": "invalid_read"}, 400)
                automatic = view == "automatic"
                surface = "explorer" if automatic else "inbox"
                result = await self.backend.observations(after, frontier, automatic=automatic)
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    page = result["page"]
                    records = await self._enrich_observation_previews(page["records"])
                    if not automatic:
                        records.sort(
                            key=lambda r: 0
                            if (r.get("reading_preview") or {}).get("explicit_add")
                            else 1
                        )
                    data = {
                        "html": self.templates.get_template("observations.html").render(
                            items=records, surface=surface, automatic=automatic,
                            continued=after is not None or page["next_cursor"] is not None,
                        ),
                        "frontier": str(page["frontier"]),
                        "next_cursor": page["next_cursor"],
                        "count": len(records),
                        "degraded": page["has_failed_job"],
                    }
            elif payload.get("kind") == "job" and set(payload) == {"kind", "job_id", "frontier"}:
                data = await read_job(self.backend, self.templates, payload["job_id"], parse_frontier(payload["frontier"]))
            elif payload.get("kind") == "source_archive" and not (
                set(payload) - {"kind", "query", "after", "expected_frontier", "limit"}
            ):
                frontier = parse_frontier(payload.get("expected_frontier"), optional=True)
                after = payload.get("after")
                if not valid_ref(after, optional=True):
                    return JSONResponse({"error": "invalid_read"}, 400)
                result = await read_source_archive(self.backend, payload.get("query"), after, frontier, payload.get("limit", 32))
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    page = result["page"]
                    query = dict(page["query"])
                    if query["kind"] == "records":
                        for key in ("from_sequence", "until_sequence"):
                            query[key] = str(query[key]) if query[key] is not None else None
                    data = {
                        "html": self.templates.get_template("source_archive.html").render(
                            page=page, page_limit=payload.get("limit", 32)
                        ),
                        "query": query,
                        "frontier": str(page["frontier"]),
                        "next_cursor": page["next_cursor"],
                        "state": page["state"],
                        "matching_count": str(page["matching_count"]) if page["matching_count"] is not None else None,
                        "count_basis": page["count_basis"],
                    }
            elif payload.get("kind") == "source_catalog" and not (
                set(payload) - {"kind", "query", "after", "expected_frontier", "limit"}
            ):
                frontier = parse_frontier(payload.get("expected_frontier"), optional=True)
                after = payload.get("after")
                if not valid_ref(after, optional=True):
                    return JSONResponse({"error": "invalid_read"}, 400)
                # source_instance_id selects the detail; the list stays the full filtered page.
                query = normalize_source_query(payload.get("query"))
                selected_id = query["source_instance_id"]
                query["source_instance_id"] = None
                result = await read_source_catalog(self.backend, query, after, frontier, payload.get("limit", 32))
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    page = result["page"]
                    selected = next((e for e in page["entries"] if e["source_instance_id"] == selected_id), None)
                    conflict = False
                    if selected_id is not None and selected is None:
                        exact = await read_source_catalog(
                            self.backend,
                            {
                                **query,
                                "source_instance_id": selected_id,
                                "include_subagents": True,
                                "imported_only": False,
                            },
                            limit=1,
                        )
                        conflict = exact["kind"] == "conflict"
                        if not conflict and len(exact["page"]["entries"]) == 1:
                            selected = exact["page"]["entries"][0]
                    timeline = None
                    if selected is not None and not conflict:
                        # Pin data_identity (fail-closed on DB replacement/purge) rather than exact
                        # frontier so harmless background appends between IPCs do not cause flicker.
                        timeline_result = await read_session_episodes(
                            self.backend,
                            selected["session_id"],
                            selected["source_instance_id"],
                            frontier=None,
                            data_identity=page["data_identity"],
                            limit=12,
                            descending=True,
                        )
                        if timeline_result["kind"] == "conflict":
                            conflict = True
                        else:
                            timeline = timeline_result["page"]
                    if conflict:
                        data = {"conflict": True}
                    else:
                        effective_frontier = (
                            max(int(page["frontier"]), int(timeline["frontier"]))
                            if timeline is not None
                            else int(page["frontier"])
                        )
                        initial_total = (
                            timeline.get("matching_count")
                            if timeline and timeline.get("matching_count") is not None
                            else len(timeline.get("episodes") or []) if timeline else 0
                        )
                        data = {
                            "html": self.templates.get_template("source_catalog.html").render(
                                groups=page["groups"], state=page["state"]
                            ),
                            "detail_html": self.templates.get_template(
                                "source_catalog_detail.html"
                            ).render(
                                item=selected,
                                timeline=timeline,
                                page_limit=12,
                                start_index=max(1, int(initial_total)),
                                descending=True,
                            ),
                            "query": {**page["query"], "source_instance_id": selected and selected["source_instance_id"]},
                            "frontier": str(effective_frontier),
                            "next_cursor": page["next_cursor"],
                            "count": len(page["entries"]),
                            "state": page["state"],
                            "matching_count": str(page["matching_count"]) if page["matching_count"] is not None else None,
                            "count_basis": page["count_basis"],
                        }
            elif payload.get("kind") == "session_episodes" and not (
                set(payload) - {
                    "kind", "session_id", "source_instance_id", "after", "expected_frontier",
                    "limit", "start_index", "descending",
                }
            ):
                frontier = parse_frontier(payload.get("expected_frontier"), optional=True)
                session_id = payload.get("session_id")
                source_instance_id = payload.get("source_instance_id")
                after = payload.get("after")
                limit = payload.get("limit", 12)
                start_index = payload.get("start_index", 1)
                descending = payload.get("descending", True)
                if (
                    not valid_ref(session_id)
                    or not valid_ref(source_instance_id, optional=True)
                    or not valid_ref(after, optional=True)
                    or type(limit) is not int
                    or not 1 <= limit <= 32
                    or type(start_index) is not int
                    or not 1 <= start_index <= 1_000_000
                    or type(descending) is not bool
                ):
                    return JSONResponse({"error": "invalid_read"}, 400)
                result = await read_session_episodes(
                    self.backend,
                    session_id,
                    source_instance_id,
                    after=after,
                    frontier=frontier,
                    limit=limit,
                    descending=descending,
                )
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    page = result["page"]
                    item_count = len(page["episodes"]) if page.get("episodes") else len(page.get("legacy_digests") or [])
                    data = {
                        "html": self.templates.get_template("session_episodes_items.html").render(
                            timeline=page, start_index=start_index, descending=descending
                        ),
                        "state": page["state"],
                        "frontier": str(page["frontier"]),
                        "next_cursor": page["next_cursor"],
                        "count": item_count,
                        "matching_count": str(page["matching_count"]) if page["matching_count"] is not None else None,
                        "pending_uncut_count": page["pending_uncut_count"],
                    }
            elif payload.get("kind") == "scopes" and not (
                set(payload) - {"kind", "query", "after", "expected_frontier", "limit"}
            ):
                frontier = parse_frontier(payload.get("expected_frontier"), optional=True)
                after = payload.get("after")
                if not valid_ref(after, optional=True):
                    return JSONResponse({"error": "invalid_read"}, 400)
                result = await read_scopes(self.backend, payload.get("query"), after, frontier, payload.get("limit", 32))
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    page = result["page"]
                    data = {
                        "html": self.templates.get_template("scopes.html").render(
                            items=page["items"]
                        ),
                        "query": page["query"],
                        "frontier": str(page["frontier"]),
                        "next_cursor": page["next_cursor"],
                        "parent_available": page["parent_available"],
                        "complete": page["complete"],
                        "names_complete": page["names_complete"],
                        "matching_count": str(page["matching_count"]) if page["matching_count"] is not None else None,
                        "count_basis": page["count_basis"],
                    }
            elif payload.get("kind") == "content" and set(payload) == {
                "kind",
                "reference",
                "frontier",
                "revision",
                "representation",
                "after",
            }:
                frontier = parse_frontier(payload["frontier"])
                if (
                    not valid_ref(payload["reference"])
                    or not valid_ref(payload["revision"])
                    or not valid_ref(payload["after"], optional=True)
                ):
                    return JSONResponse({"error": "invalid_read"}, 400)
                if payload["representation"] == "source_text":
                    result = await read_source_content(
                        self.backend, payload["reference"], frontier, payload["revision"], payload["after"],
                    )
                else:
                    result = await read_record_content(
                        self.backend, payload["reference"], frontier, payload["revision"], payload["representation"], payload["after"],
                    )
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    content = result["content"]
                    data = {
                        "html": self.templates.get_template("content.html").render(content=content),
                        "text": content["text"],
                        "state": content["state"],
                        "previous_cursor": content["previous_cursor"],
                        "next_cursor": content["next_cursor"],
                        "frontier": str(content["frontier"]),
                        **{
                            key: str(content[key]) if content[key] is not None else None
                            for key in ("total_bytes", "range_start", "range_end")
                        },
                    }
            elif payload.get("kind") == "sources" and set(payload) - {"limit"} == {
                "kind",
                "reference",
                "frontier",
                "revision",
                "after",
            }:
                frontier = parse_frontier(payload["frontier"])
                if (
                    not valid_ref(payload["reference"])
                    or not valid_ref(payload["revision"])
                    or not valid_ref(payload["after"], optional=True)
                ):
                    return JSONResponse({"error": "invalid_read"}, 400)
                result = await read_source_links(self.backend, payload["reference"], frontier,
                    payload["revision"], payload["after"], payload.get("limit", 32))
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    data = {
                        "html": self.templates.get_template("sources.html").render(**result),
                        "frontier": str(result["frontier"]),
                        "next_cursor": result["next_cursor"],
                        "status": result["status"],
                        "matching_count": str(result["matching_count"]) if result["matching_count"] is not None else None,
                        "count_basis": result["count_basis"],
                    }
            elif payload.get("kind") == "revisions" and set(payload) - {"limit"} == {
                "kind",
                "reference",
                "frontier",
                "revision",
                "after",
            }:
                frontier = parse_frontier(payload["frontier"])
                if (
                    not valid_ref(payload["reference"])
                    or not valid_ref(payload["revision"])
                    or not valid_ref(payload["after"], optional=True)
                ):
                    return JSONResponse({"error": "invalid_read"}, 400)
                result = await read_revisions(self.backend,
                    payload["reference"], frontier, payload["revision"], payload["after"], payload.get("limit", 32)
                )
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    data = {
                        "html": self.templates.get_template("revisions.html").render(
                            items=result["items"], source_revision=payload["revision"],
                            status=result["status"], matching_count=result["matching_count"],
                        ),
                        "frontier": str(result["frontier"]),
                        "next_cursor": result["next_cursor"],
                        "matching_count": str(result["matching_count"]) if result["matching_count"] is not None else None,
                        "state": result["status"],
                    }
            elif payload.get("kind") == "proposal_confirmation" and set(payload) == {
                "kind", "proposal_id", "revision", "frontier", "review_digest",
            }:
                proposal_id, revision = proposal_coordinates(payload["proposal_id"], payload["revision"])
                digest = proposal_digest(payload["review_digest"])
                data = await read_review_confirmation(self.backend, proposal_id, revision, parse_frontier(payload["frontier"]), digest)
            elif payload.get("kind") == "proposal_creation_form" and set(payload) == {"kind", "scope", "frontier"}:
                reference, scope = proposal_creation_scope(payload["scope"])
                frontier = parse_frontier(payload["frontier"])
                if not frontier or not await self.backend.web_creation_scope_available(scope, frontier):
                    data = {"conflict": True}
                else:
                    scope_display = await _resolve_scope_display(self.backend, scope, frontier)
                    data = {"html": self.templates.get_template("proposal_creation.html").render(
                        reference=reference, scope=scope, scope_display=scope_display,
                        frontier=frontier, request_id=_request_id())}
            elif payload.get("kind") in ("proposal_atom_edit", "proposal_procedure_edit"):
                edit_key = payload["kind"].removeprefix("proposal_")
                if set(payload) != {"kind", "proposal_id", "revision", "frontier", "review_digest", edit_key}:
                    raise BackendError("invalid_input")
                proposal, revision = proposal_coordinates(payload["proposal_id"], payload["revision"])
                frontier = parse_frontier(payload["frontier"])
                digest = proposal_digest(payload["review_digest"])
                edit = PROPOSAL_EDIT_FIELDS[edit_key](payload[edit_key])
                result = await self.backend.proposal_review(proposal, revision, frontier, digest, edit={edit_key: edit})
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                elif (
                    (candidate := result.get(edit_key + "_preview")) is not None
                    and result["confirmation_digest"]
                    and (original := result["review"]["proposal"]["payload"]["value"].get("draft")) is not None
                ):
                    original_proposal = result["review"]["proposal"]
                    target = edit_key.removesuffix("_edit")
                    changes = draft_changes(target, original, candidate if target == "atom" else candidate["draft"])
                    data = {"html": self.templates.get_template("proposal_edit.html").render(
                        proposal=proposal, revision=revision, frontier=result["frontier"], digest=result["confirmation_digest"],
                        edit=edit, changes=changes, candidate=candidate, request_id=_request_id(),
                        base=original_proposal["base_revision_id"], target=target,
                    )}
                else:
                    data = {"unavailable": True}
            elif payload.get("kind") == "detail" and set(payload) - {"usage_after"} == {
                "kind",
                "reference",
                "frontier",
                "revision",
                "surface",
                "object_kind",
            }:
                frontier = parse_frontier(payload["frontier"])
                surface = payload["surface"]
                usage_after = payload.get("usage_after")
                with_usage = "usage_after" in payload
                kind = payload["object_kind"]
                if with_usage and ((surface, kind) not in (("inbox", "revision_proposal_revision"), ("explorer", "procedure_revision"))
                    or not _uuid7(payload["revision"]) or (usage_after is not None and not valid_procedure_usage_cursor(usage_after))):
                    raise BackendError("invalid_input")
                if (
                    surface not in ("explorer", "inbox", "system")
                    or not isinstance(payload["object_kind"], str)
                    or not 0 < len(payload["object_kind"]) <= 64
                    or not valid_ref(payload["reference"])
                    or not valid_ref(payload["revision"], optional=True)
                ):
                    return JSONResponse({"error": "invalid_read"}, status_code=400)
                if kind == "job" or payload["reference"].startswith("runtime:job:"):
                    raise BackendError("invalid_input")
                if payload["object_kind"] in ("source_receipt", "source_observation"):
                    result = await read_source_detail(self.backend, payload["reference"], frontier,
                        payload["revision"], payload["object_kind"])
                elif surface == "inbox" and payload["object_kind"] == "revision_proposal_revision":
                    proposal_id, revision = proposal_coordinates(payload["reference"], payload["revision"])
                    result = await read_review_detail(self.backend, proposal_id, revision, frontier, usage_after)
                elif surface == "explorer" and payload["object_kind"] == "procedure_revision":
                    result = await read_procedure_detail(
                        self.backend, payload["reference"], frontier, payload["revision"], usage_after,
                    )
                elif payload["object_kind"] in DETAIL_KINDS and (
                    surface == "explorer" or payload["object_kind"] in NATIVE_DETAIL_KINDS
                ):
                    reader = read_usage_detail if payload["object_kind"] in USAGE_DETAIL_KINDS else read_record_detail
                    prefetch_alias = (
                        surface == "explorer"
                        and payload["object_kind"] == "atom_revision"
                        and payload["reference"].startswith("atom:")
                        and payload["reference"] != payload["revision"]
                    )
                    if prefetch_alias:
                        result, alias_prefetched = await asyncio.gather(
                            reader(self.backend, payload["reference"], frontier, payload["revision"], payload["object_kind"]),
                            self.backend.read_record_window(payload["reference"], None),
                        )
                    else:
                        result = await reader(
                            self.backend, payload["reference"], frontier, payload["revision"], payload["object_kind"],
                        )
                        alias_prefetched = None
                    if surface == "explorer" and payload["object_kind"] == "atom_revision" and result.get("items"):
                        item = result["items"][0]
                        atom = (item["semantic_detail"].get("content") or {}).get("value")
                        if atom:
                            await _enrich_semantic_context(
                                self.backend, result, scope=atom.get("scope"),
                                evidence_refs=atom.get("evidence_refs"), frontier=frontier,
                            )
                        if (atom and atom["lifecycle_status"] == "active"
                            and atom["scope"]["kind"] in ("task", "worktree", "repository")):
                            body_frontier, identity = result["read_boundary"]
                            if (alias_prefetched is not None
                                and item["object_ref"] == payload["reference"]
                                and alias_prefetched.get("page", {}).get("state", {}).get("data_identity") == identity):
                                alias = alias_prefetched
                            else:
                                alias = await self.backend.read_record_window(item["object_ref"], None, data_identity=identity)
                            page = alias.get("page", {})
                            if (page.get("content_state") == "ready"
                                and page["selection"]["revision_ref"] == item["revision_ref"]
                                and page["state"]["frontier"] == body_frontier):
                                result["correction_frontier"] = body_frontier
                    elif payload["object_kind"] == "procedure_revision" and result.get("items"):
                        proc = (result["items"][0]["semantic_detail"].get("content") or {}).get("value")
                        draft = proc.get("draft") if proc else None
                        if draft:
                            await _enrich_semantic_context(
                                self.backend, result, scope=draft.get("scope"),
                                evidence_refs=draft.get("evidence_refs"), frontier=frontier,
                            )
                    elif payload["object_kind"] == "work_episode" and result.get("items"):
                        await _enrich_work_episode_detail(self.backend, result, frontier)
                    elif payload["object_kind"] == "semantic_digest" and result.get("items"):
                        await _enrich_digest_episode_header(self.backend, result)
                else:
                    raise BackendError("invalid_input")
                if (surface == "explorer" and kind == "procedure_revision" and result.get("items")
                    and self.backend.confirmation_available):
                    item = result["items"][0]
                    if (item["semantic_detail"]["state"] == "ready"
                        and item.get("publication_state") in ("active_probationary", "active_stable", "review_hold")):
                        body_frontier, identity = result["read_boundary"]
                        alias = await self.backend.read_record_window(item["object_ref"], None, data_identity=identity)
                        page = alias.get("page", {})
                        if (page.get("content_state") == "ready" and page["state"]["frontier"] == body_frontier
                            and page["selection"]["revision_ref"] == item["revision_ref"]):
                            result["suspend_frontier"] = body_frontier
                data = present_detail(self.templates, result, surface)
            elif payload.get("kind") == "system_diagnostics" and set(payload) == {"kind"}:
                data = await read_system_overview(self.backend, self.templates)
            elif payload.get("kind") == "forget_preview":
                data = await read_forget_preview(self.backend, payload)
            elif payload.get("kind") == "purge_preview":
                data = await read_purge_preview(self.backend, payload)
            else:
                return JSONResponse({"error": "read_unavailable"}, status_code=400)
        except BackendError as error:
            if error.code == "read_deadline":
                return JSONResponse({"error": "read_deadline"}, status_code=504)
            status_map = {
                "invalid_input": (400, "invalid_input"),
                "conflict": (409, "conflict"),
                "untrusted": (403, "untrusted"),
                "not_found": (404, "not_found"),
                "resource_exhausted": (413, "resource_exhausted"),
                "maintenance_mode": (503, "maintenance_mode"),
            }
            code, label = status_map.get(error.code, (503, "daemon_unavailable"))
            return JSONResponse({"error": label}, status_code=code)
        if self.session is not current or not self.authenticated(request):
            return JSONResponse({"error": "session_expired"}, status_code=401)
        return JSONResponse(data)


def proposal_digest(digest):
    if not valid_hex64(digest):
        raise BackendError("invalid_input")
    return digest


async def _run_uncertain_on_transport(coro, request_id):
    try:
        return await coro
    except BackendError as error:
        if error.code in ("invalid_input", "conflict", "untrusted", "not_found", "maintenance_mode"):
            raise
        return {"status": "unknown", "request_id": request_id}


def proposal_creation_scope(value):
    if not isinstance(value, dict):
        raise BackendError("invalid_input")
    for kind, field, prefix in (("task", "task_id", "task:"), ("repository", "repository_instance_id", "repo:")):
        if value.get("kind") != kind or set(value) != {"kind", field}:
            continue
        reference = value[field]
        if isinstance(reference, str) and reference.startswith(prefix) and _uuid7(reference[len(prefix):]):
            return reference, {"kind": kind, field: reference}
    raise BackendError("invalid_input")


def proposal_atom_edit(value):
    fields = ("text", "subject", "predicate", "object")
    if not isinstance(value, dict) or set(value) != set(fields):
        raise BackendError("invalid_input")
    if any(not isinstance(value[key], str) for key in fields[:-1]):
        raise BackendError("invalid_input")
    if value["object"] is not None and not isinstance(value["object"], str):
        raise BackendError("invalid_input")
    # Native wire frames require the DTO field order, not the browser's JSON key order.
    return {key: value[key] for key in fields}


def proposal_procedure_seed(repository_id, value):
    if not isinstance(value, dict) or set(value) != {"kind", "title", "description", "excludes"}:
        raise BackendError("invalid_input")
    if value["kind"] not in ("workflow", "diagnostic", "guardrail"):
        raise BackendError("invalid_input")
    if not isinstance(value["title"], str) or not isinstance(value["description"], str):
        raise BackendError("invalid_input")
    title, description = value["title"].strip(), value["description"].strip()
    if not title or not description:
        raise BackendError("invalid_input")
    excludes = value["excludes"]
    if not isinstance(excludes, list) or not all(isinstance(line, str) for line in excludes):
        raise BackendError("invalid_input")
    clean_excludes = [line.strip() for line in excludes if line.strip()][:8]
    return {
        "repository_instance_id": repository_id,
        "kind": value["kind"],
        "title": title,
        "description": description,
        "stage": "implement",
        "goals": [title],
        "excludes": clean_excludes,
        "stages": [],
    }


def proposal_procedure_edit(value):
    fields = ("title", "summary", "stages", "done")
    done_fields = ("success", "abort", "verify")
    if not isinstance(value, dict) or set(value) != set(fields):
        raise BackendError("invalid_input")
    if any(not isinstance(value[key], str) for key in fields[:2]):
        raise BackendError("invalid_input")
    if not isinstance(value["done"], dict) or set(value["done"]) != set(done_fields):
        raise BackendError("invalid_input")
    for lines in (value["stages"], *value["done"].values()):
        if not isinstance(lines, list) or not all(isinstance(line, str) for line in lines):
            raise BackendError("invalid_input")
    return {
        "title": value["title"], "summary": value["summary"], "stages": value["stages"],
        "done": {key: value["done"][key] for key in done_fields},
    }


PROPOSAL_EDIT_FIELDS = {"atom_edit": proposal_atom_edit, "procedure_edit": proposal_procedure_edit}


def proposal_disposition(value):
    if isinstance(value, dict):
        if value == {"kind": "reject"}:
            return value
        if (set(value) == {"kind", "waiting_on"} and value["kind"] == "defer"
            and value["waiting_on"] in ("new_evidence", "target_revision_change", "objective_verifier",
                                         "conflict_resolution", "manual_review")):
            return value
    raise BackendError("invalid_input")


def proposal_coordinates(proposal_id, revision):
    prefix = "proposal:"
    if (not isinstance(proposal_id, str) or not proposal_id.startswith(prefix)
        or not _uuid7(proposal_id[len(prefix):]) or not _uuid7(revision)):
        raise BackendError("invalid_input")
    return proposal_id, revision


async def read_review_detail(backend, proposal_id, revision, frontier, usage_after=None):
    result = await backend.proposal_review(proposal_id, revision, frontier)
    if result["kind"] != "proposal_review":
        return result
    # The exact draft can be reread at a newer frontier, but its ledger cursor cannot.
    if usage_after is not None and result["frontier"] != frontier:
        return {"kind": "conflict"}
    item = review_item(result)
    result["items"] = [item] if item is not None else []
    review, base = result.pop("review"), result.pop("proposal_base")
    proposal = review["proposal"] if review is not None else None
    atom_refs = core_review_atom_refs(proposal)
    if atom_refs is not None:
        result["core_review_pair"] = await read_core_review_pair(backend, proposal, result["frontier"], atom_refs)
        if result["core_review_pair"] is None:
            result["web_accept_available"] = False
    else:
        result["base_comparison"] = await read_base_comparison(backend, review, base, result["frontier"], usage_after)
        result["usage_continuing"] = usage_after is not None
    if proposal is not None:
        draft = (proposal.get("payload") or {}).get("value", {}).get("draft")
        scope = draft.get("scope") if isinstance(draft, dict) else None
        if scope is None and base and base.get("state") == "ready" and base.get("content"):
            base_val = base["content"].get("value") or {}
            scope = base_val.get("scope") or (base_val.get("draft") or {}).get("scope")
        await _enrich_semantic_context(
            backend, result, scope=scope, evidence_refs=proposal.get("evidence_refs"),
            frontier=result.get("frontier"),
        )
    return result


async def read_review_confirmation(backend, proposal_id, revision, frontier, digest):
    result = await backend.proposal_review(proposal_id, revision, frontier, digest)
    confirmation = "unavailable"
    if result["kind"] == "conflict":
        confirmation = "conflict"
    elif result["review"] is not None and result["confirmation_digest"] == digest:
        proposal = result["review"]["proposal"]
        atom_refs = core_review_atom_refs(proposal)
        if atom_refs is None or await read_core_review_pair(backend, proposal, result["frontier"], atom_refs) is not None:
            confirmation = "matches"
    return {"confirmation": confirmation, "edit_available": confirmation == "matches" and result.get("web_edit_available", False)}


def present_detail(templates, result, surface):
    if result["kind"] == "conflict":
        return {"conflict": True}
    item = result["items"][0] if len(result["items"]) == 1 else None
    evidence = item.get("evidence_detail") if item else None
    presentation = evidence.get("protected_presentation") if evidence else None
    preview = (
        presentation.get("text")
        if presentation and presentation.get("kind") in ("inline", "preview")
        else None
    )
    semantic = item.get("semantic_detail") if item else None
    content = semantic.get("content") if semantic and semantic.get("state") == "ready" else None
    semantic_text = None
    if content and content["kind"] == "atom":
        semantic_text = content["value"]["value"]["text"]
    elif content and content["kind"] == "procedure":
        semantic_text = content["value"]["draft"]["summary"]
    reading_record = item and (item["object_kind"] in NATIVE_DETAIL_KINDS
                               or item["object_kind"] in ("source_receipt", "source_observation"))
    template = "detail.html" if surface == "explorer" or reading_record else "observation_detail.html"
    selection = (
        {
            "key": item["stable_key"],
            "revision": item["revision_ref"],
            "object": item["object_ref"],
            "kind": item["object_kind"],
            "surface": surface,
        }
        if item
        else None
    )
    correction_frontier = result.get("correction_frontier")
    suspend_frontier = result.get("suspend_frontier")
    negative_requests = (
        {choice["decision"]: _request_id() for choice in content["review_evidence"]["choices"]}
        if content and content.get("negative_review_frontier") else {}
    )
    return {
        "html": templates.get_template(template).render(
            items=result["items"], surface=surface,
            frontier=result.get("frontier"), confirmation_digest=result.get("confirmation_digest"),
            core_anchor=result.get("core_anchor"), core_review_pair=result.get("core_review_pair"),
            base_comparison=result.get("base_comparison"), usage_continuing=result.get("usage_continuing", False),
            usage_loaded="procedure_usage" in result, procedure_usage=result.get("procedure_usage"),
            procedure_negatives=result.get("procedure_negatives"),
            acceptance_request_id=_request_id() if result.get("web_accept_available") else None,
            disposition_request_id=_request_id() if result.get("web_disposition_available") else None,
            web_edit_available=result.get("web_edit_available", False), web_support_repair=result.get("web_support_repair", False),
            correction_frontier=correction_frontier, correction_request_id=_request_id() if correction_frontier else None,
            suspend_frontier=suspend_frontier, suspend_request_id=_request_id() if suspend_frontier else None,
            negative_requests=negative_requests,
            episode_digests=result.get("episode_digests"),
            episode_turns=result.get("episode_turns"),
            digest_episode=result.get("digest_episode"),
            scope_display=result.get("scope_display"),
            source_digests=result.get("source_digests") or [],
        ),
        "source_preview": preview,
        "semantic_text": semantic_text,
        "selection": selection,
    }


def present_memory_query(query):
    result = dict(query)
    window = query.get("time_range")
    if window is not None:
        result["time_range"] = {
            "basis": window["basis"],
            "from_us": str(window["from_us"]) if window["from_us"] is not None else None,
            "until_us": str(window["until_us"]) if window["until_us"] is not None else None,
        }
    return result


def display_field_value(text):
    value = _decode(text.encode("utf-8"))
    # Preserve Native's bounded JSON presentation instead of expanding deeply
    # nested values or re-encoding their numbers in the Web process.
    return value if isinstance(value, str) else text


_MEMORY_LAYERS = {
    "source_observation": ("L0", "原始证据", "原始证据：采集或导入的原始对话与工具记录"),
    "source_receipt": ("L0", "原始证据", "原始证据：受保护的来源导入与采集回执"),
    "evidence_surface": ("L0", "原始对话", "原始对话：可供追溯检索的原始会话正文"),
    "work_episode": ("L1", "工作片段", "片段与摘要：按阶段切分的工作过程片段"),
    "semantic_digest": ("L1", "摘要", "片段与摘要：从会话或工作片段整理出的摘要"),
    "atom_revision": ("L2", "长期记忆", "长期资产：经确认生效的长期事实、决策或约束"),
    "procedure_revision": ("L2", "正式方法", "长期资产：跨多次实践沉淀的可复用方法"),
    "core_membership": ("L3", "核心规则", "核心规则：经授权纳入仓库或全局 Core 的长期约束"),
}

_PROPOSAL_LAYERS = {
    "core_membership": ("L3", "规则提案", "候选提案：拟纳入仓库或全局 Core 的核心规则，待审"),
    "procedure": ("L2", "方法提案", "候选提案：拟沉淀为正式方法，审核通过前仅作参考"),
    "atom": ("L2", "记忆提案", "候选提案：拟沉淀为长期记忆条目，审核通过前仅作参考"),
}


def _memory_layer(object_kind, target_kind=None):
    entry = (
        _PROPOSAL_LAYERS.get(target_kind, _PROPOSAL_LAYERS["atom"])
        if object_kind == "revision_proposal_revision"
        else _MEMORY_LAYERS.get(object_kind)
    )
    if entry is None:
        return None
    code, name, desc = entry
    return {"code": code, "label": f"{code} {name}", "tone": code.lower(), "desc": f"{code} {desc}"}


_ENUM_LABELS = {
    "active": "活跃", "fading": "变淡", "dormant": "已休眠",
    "idle_expired": "长期未用休眠", "scope_closed": "任务/工作树已结束",
    "probationary_idle": "试用期长期未用", "probationary_no_positive": "试用期多次未见正向结果",
    "dream_mechanical_expired": "提案超时自动关闭",
    "dream_mechanical_deferred_limit": "提案多次延后自动关闭",
    "active_probationary": "试用中", "active_stable": "已稳定",
    "review_hold": "待复核", "suspended": "已停用", "rolled_back": "已回滚",
    "superseded": "已被替代", "deprecated": "已弃用", "immutable": "已定稿",
    "derived": "自动摘要", "not_applicable": "不适用", "unverified": "未验证",
    "supported": "有支持", "disputed": "有争议", "refuted": "已反驳",
    "user_explicit": "用户明确授权", "project_policy": "项目策略",
    "objective_evidence": "客观证据", "agent_inferred": "模型归纳", "imported_claim": "导入声明",
    "pending": "待审核", "accepted": "已接受", "rejected": "已拒绝", "deferred": "已延期",
    "manual_required": "需人工确认", "auto_eligible": "可自动接受", "blocked": "已拦截",
    "create": "新建", "replace": "替换", "merge": "合并", "split": "拆分", "deprecate": "弃用",
    "procedure": "方法", "atom": "记忆", "core_membership": "长期规则",
    "constraint": "约束", "decision": "决策", "failure": "避坑", "fact": "事实",
    "outcome": "结果", "result": "产物", "hypothesis": "假设", "claim": "断言",
    "rationale": "理由", "annotation": "注释",
    "workflow": "工作流", "guardrail": "护栏", "checklist": "检查清单", "playbook": "手册",
    "complete": "完整", "partial": "部分", "unknown": "未知", "opaque": "不可解析",
    "user": "用户", "assistant": "助手", "tool": "工具", "system": "系统", "host": "宿主", "imported": "导入",
    "message": "对话消息", "tool_call": "工具调用", "tool_result": "工具结果", "intent": "工具意图",
    "ambiguous": "归属待定", "verified": "已核验", "non_repository": "非仓库目录",
    "valid": "有效", "insufficient": "支持不足", "invalidated": "已失效", "revalidation_pending": "待复验",
    "user_statement": "用户原话", "agent_claim": "助手陈述", "observed": "客观观察",
    "completed": "正常完成", "unsupported": "不支持", "budget_exhausted": "预算不足",
    "stale_generation": "版本已过期", "source_unavailable": "来源不可用",
    "source_replaced": "来源已改写", "revoked": "已撤销", "integrity_failure": "完整性校验失败",
    "inventory_missing": "缺少库存快照", "historical_capture_unobserved": "历史未观测",
    "natural_execution_unobserved": "自然执行未观测",
    "revision_proposal_revision": "待审提案修订", "semantic_digest": "会话摘要",
    "work_episode": "工作片段", "diagnostic": "诊断", "current": "当前",
    "procedure_revision": "正式方法", "atom_revision": "记忆条目",
    "source_observation": "来源观察", "source_receipt": "来源回执",
    "proposal": "提案", "none": "无", "available": "可执行",
    "repository": "仓库", "worktree": "工作树", "task": "任务",
    "session_import_v1": "导入会话", "message_normalize_v1": "消息归一化",
    "physical_normalization": "消息格式整理",
    "capture_reconciliation": "采集归档核对",
    "semantic_synthesis_v1": "AI 整理摘要",
    "phase_refinement_v1": "AI 细化片段阶段",
    "procedure_review_v1": "AI 方法提案复核", "asset_extraction_v1": "AI 提炼长期记忆",
    "procedure_distillation_v1": "方法提炼",
    "deep_dream_v1": "深度整理",
    "mechanical_forgetting_v1": "记忆自动休眠巡检",
    "core_automatic_membership_v1": "核心记忆自动归属",
    "capability_inventory_v1": "代码库能力清单扫描",
    "repository_scope_purge_v1": "清空项目数据",
    "object_forget_v1": "记忆遗忘清理",
    "two_pass_gc_v1": "存储空间回收",
    "orphan_gc_v1": "清理冗余临时文件",
    "quiesced_backup_create_v1": "创建后台备份",
    "quiesced_backup_verify_v1": "校验备份",
    "deep_dream_descriptive": "深度整理自动接受",
    "deep_dream_merged": "深度整理已合并",
    "session_episode_segmentation_v1": "会话片段切分",
    "episode_finalization": "片段闭合整理", "budget_backstop": "窗口上限整理",
    "manual": "手动整理", "source_archive": "归档整理",
    "orient": "定位", "inspect": "检查", "reproduce": "复现", "diagnose": "诊断",
    "design": "设计", "implement": "实现", "verify": "验证", "execute": "执行",
    "analyze": "分析", "recover": "恢复", "deliver": "交付",
    "open": "进行中", "closed": "已闭合",
    "provisional": "暂定边界", "candidate": "候选边界", "confirmed": "已确认边界",
    "deterministic_only": "基础汇总", "llm_enriched": "AI 已整理", "rejected_invalid": "生成未通过校验",
    "exact": "完整存档", "redacted": "已脱敏存档", "truncated": "截断存档",
    "scope": "适用范围", "trigger": "触发条件", "condition": "前置条件", "reason": "原因",
    "exception": "例外情况", "fallback": "兜底方案", "impact": "影响", "environment": "运行环境",
    "context": "上下文", "component": "涉及组件", "category": "分类", "source": "来源",
    "status": "状态", "version": "版本", "target": "目标",
}

_OMISSION_CATEGORIES = {
    "episode_input_budget": "部分工具输出已裁剪",
    "baseline": "缺少基线对照",
    "generalization": "泛化范围受限",
    "provenance": "来源证明未闭环",
    "open": "未完结事项",
}

_OMISSION_REASONS = {
    "Large tool-call outputs were pre-compressed and oversized fields were head+tail trimmed within the provider budget.":
        "过长的工具调用输出在输入模型前已按长度上限做预压缩与首尾裁剪，原内容仍可在原对话中查看。",
    "Large tool-call outputs were selectively pre-compressed within the provider budget.":
        "过长的工具调用输出在输入模型前已按预算做选择性预压缩，原内容仍可在原对话中查看。",
    "Oversized protected fields were head+tail trimmed within the provider budget.":
        "部分超长原始字段在输入模型前已按长度上限做首尾裁剪，原内容仍可在原对话中查看。",
}


def _human_omission_category(value):
    if not isinstance(value, str):
        return ""
    text = value.strip()
    return _OMISSION_CATEGORIES.get(text, _readable_label(text) or text)


def _human_omission_reason(value):
    if not isinstance(value, str):
        return ""
    text = value.strip()
    return _OMISSION_REASONS.get(text, text)

_RE_BOLD = re.compile(r"\*\*([^\n*]+?)\*\*")
_RE_CODE = re.compile(r"`([^`\n]+?)`")
_RE_MD_LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
_RE_LEADING_REF = re.compile(r"^(?:proposal|sdig|proc|atom|obs|src):[0-9a-f-]{12,}\s*")


def _format_human_prose(text):
    if not isinstance(text, str):
        return ""
    escaped = str(escape(text))
    escaped = _RE_MD_LINK.sub(r'<span class="prose-link">\1</span>', escaped)
    escaped = _RE_CODE.sub(r'<code class="inline-code">\1</code>', escaped)
    escaped = _RE_BOLD.sub(r"<strong>\1</strong>", escaped)
    return Markup(escaped)


def _wbr_snake(text):
    return Markup(str(escape(text)).replace("_", "_<wbr>")) if isinstance(text, str) else text


def _clean_search_hit(text):
    if not isinstance(text, str):
        return {"badge": "", "text": ""}
    body = _RE_LEADING_REF.sub("", text.strip())
    badge = ""
    disclaimer = "Unaccepted method hypothesis; effectiveness unverified."
    if body.startswith(disclaimer):
        badge = "待审核假设"
        body = body[len(disclaimer):].strip()
    return {"badge": badge, "text": body}


def _translate_enum(value):
    if value is None:
        return ""
    return _ENUM_LABELS.get(str(value), str(value))


def _format_review_reason(value):
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if text.startswith("deep_dream_v1:"):
        detail = text.split(":", 1)[1].strip()
        return f"深度整理：{detail}" if detail else "深度整理"
    return _ENUM_LABELS.get(text, text)


def _format_local_time(value, seconds=False):
    if value is None:
        return "未记录"
    try:
        us = int(value)
        fmt = "%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M"
        return datetime.fromtimestamp(us / 1_000_000).strftime(fmt)
    except (ValueError, TypeError, OverflowError, OSError):
        return str(value)


def _format_uuid7_time(value, seconds=False):
    if not isinstance(value, str):
        return None
    tail = value.rsplit(":", 1)[-1]
    if not _uuid7(tail):
        return None
    return _format_local_time(int(tail[:8] + tail[9:13], 16) * 1000, seconds=seconds)


def _format_episode_time_range(ep):
    if not isinstance(ep, dict):
        return None
    start_us = ep.get("started_at_us")
    end_us = ep.get("ended_at_us")
    if start_us is None and end_us is None:
        return None
    if start_us is None:
        start_us = end_us
    elif end_us is None:
        end_us = start_us
    try:
        start = datetime.fromtimestamp(int(start_us) / 1_000_000)
        end = datetime.fromtimestamp(int(end_us) / 1_000_000)
    except (ValueError, TypeError, OverflowError, OSError):
        return None
    if end < start:
        start, end = end, start
    full_start = start.strftime("%Y-%m-%d %H:%M:%S")
    full_end = end.strftime("%Y-%m-%d %H:%M:%S")
    full = full_start if full_start == full_end else f"{full_start} ~ {full_end}"
    if full_start == full_end:
        short = full_start
    elif start.date() == end.date():
        if start.strftime("%H:%M") == end.strftime("%H:%M"):
            short = f"{full_start} ~ {end.strftime('%H:%M:%S')}"
        else:
            short = f"{start.strftime('%Y-%m-%d %H:%M')} ~ {end.strftime('%H:%M')}"
    elif start.year == end.year:
        short = f"{start.strftime('%Y-%m-%d %H:%M')} ~ {end.strftime('%m-%d %H:%M')}"
    else:
        short = f"{start.strftime('%Y-%m-%d %H:%M')} ~ {end.strftime('%Y-%m-%d %H:%M')}"
    return {"short": short, "full": full}


def _shorten_ref(value):
    if not isinstance(value, str):
        return str(value)
    if ":" in value:
        prefix, rest = value.split(":", 1)
        if len(rest) > 14:
            return f"{prefix}:{rest[:8]}"
    if len(value) > 20:
        return f"{value[:12]}…"
    return value


def _format_validity_interval(interval):
    if not isinstance(interval, dict):
        return str(interval) if interval is not None else "未记录"
    start = _format_local_time(interval.get("valid_from_us"), seconds=True) if interval.get("valid_from_us") is not None else "起始未限"
    end = _format_local_time(interval.get("valid_until_us"), seconds=True) if interval.get("valid_until_us") is not None else "长期有效"
    return f"{start} — {end}"


def _jsonl_turn(role, label, text, ts=None, *, is_raw=False, is_meta=False):
    return {"role": role, "label": label, "text": text, "timestamp": ts, "is_raw": is_raw, "is_meta": is_meta}


def _compact_tool_args(args, limit=260):
    if args is None:
        return ""
    text = args.strip() if isinstance(args, str) else ""
    if not isinstance(args, str):
        try:
            text = json.dumps(args, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError):
            text = str(args)
    return text if len(text) <= limit else text[:limit] + "…"


def _extract_pi_blocks(content):
    if isinstance(content, str):
        stripped = content.strip()
        return ([stripped] if stripped else []), []
    if not isinstance(content, list):
        return [], []
    texts, tool_calls = [], []
    for block in content:
        if not isinstance(block, dict):
            continue
        btype = block.get("type")
        if btype == "text" and isinstance(block.get("text"), str) and block["text"].strip():
            texts.append(block["text"].strip())
        elif btype == "toolCall":
            name = block.get("name") or "tool"
            tool_calls.append(f"[调用工具 {name}] {_compact_tool_args(block.get('arguments'))}".strip())
    return texts, tool_calls


_META_TYPE_LABELS = {
    "session": "会话开始",
    "model_change": "切换模型",
    "thinking_level_change": "思考深度变更",
    "custom_message": "上下文注入",
    "compaction": "上下文压缩",
    "branch_summary": "分支摘要",
}
_AGY_META_TYPE_LABELS = {
    "SYSTEM_MESSAGE": "系统消息",
    "CHECKPOINT": "上下文压缩",
    "ERROR_MESSAGE": "错误消息",
}
_RE_JSON_STR_FIELD = re.compile(r'"([A-Za-z_][A-Za-z0-9_]*)"\s*:\s*"((?:\\.|[^"\\])*)"')
_RE_JSON_TRUNC_FIELD = re.compile(r'"(text|message|output|summary|command)"\s*:\s*"((?:\\.|[^"\\])*)')
_RE_AGY_STRIP_BLOCKS = re.compile(
    r"<ADDITIONAL_METADATA>.*?(?:</ADDITIONAL_METADATA>|$)|<USER_SETTINGS_CHANGE>.*?(?:</USER_SETTINGS_CHANGE>|$)",
    re.DOTALL,
)


def _clean_agy_user_content(raw):
    text = raw or ""
    open_tag, close_tag = "<USER_REQUEST>", "</USER_REQUEST>"
    pos = 0
    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        matched = False
        for otag, ctag in (
            ("<ADDITIONAL_METADATA>", "</ADDITIONAL_METADATA>"),
            ("<USER_SETTINGS_CHANGE>", "</USER_SETTINGS_CHANGE>"),
        ):
            if text.startswith(otag, pos):
                end = text.find(ctag, pos + len(otag))
                if end != -1:
                    pos = end + len(ctag)
                    matched = True
                    break
        if not matched:
            break
    open_idx = text.find(open_tag, pos)
    if open_idx != -1:
        body_start = open_idx + len(open_tag)
        close_idx = text.rfind(close_tag, body_start)
        if close_idx != -1:
            before = _RE_AGY_STRIP_BLOCKS.sub("", text[:open_idx])
            body = text[body_start:close_idx]
            after = _RE_AGY_STRIP_BLOCKS.sub("", text[close_idx + len(close_tag):])
            return f"{before}{body}{after}".strip()
    text = _RE_AGY_STRIP_BLOCKS.sub("", text)
    return text.replace(open_tag, "").replace(close_tag, "").strip()


def _strip_agy_generic_timestamps(raw):
    lines = (raw or "").splitlines()
    idx = 0
    while idx < len(lines) and (not lines[idx].strip() or lines[idx].startswith(("Created At:", "Completed At:"))):
        idx += 1
    return "\n".join(lines[idx:]).strip()


def _unescape_json_fragment(raw):
    if not raw:
        return ""
    if raw.endswith("\\") and not raw.endswith("\\\\"):
        raw = raw[:-1]
    try:
        return json.loads(f'"{raw}"')
    except ValueError:
        return raw.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"').replace("\\\\", "\\")


def _first_trunc_field(stripped, name):
    for m in _RE_JSON_TRUNC_FIELD.finditer(stripped):
        if m.group(1) == name:
            val = _unescape_json_fragment(m.group(2)).strip()
            if val:
                return val
    return ""


def _scan_top_level_json_prefix(stripped):
    """Depth-aware scanner for top-level keys/strings in a truncated JSON object prefix."""
    str_fields = {}
    present = set()
    n = len(stripped)
    if not stripped or stripped[0] != "{":
        return str_fields, present

    def _read_json_string(start):
        i = start + 1
        escaped = False
        while i < n:
            ch = stripped[i]
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                return stripped[start + 1 : i], i + 1, True
            i += 1
        return stripped[start + 1 :], n, False

    i = 1
    while i < n:
        while i < n and stripped[i] in " \t\r\n,":
            i += 1
        if i >= n or stripped[i] == "}":
            break
        if stripped[i] != '"':
            break
        raw_key, i, closed = _read_json_string(i)
        if not closed:
            break
        key = _unescape_json_fragment(raw_key)
        while i < n and stripped[i] in " \t\r\n":
            i += 1
        if i >= n or stripped[i] != ":":
            break
        i += 1
        while i < n and stripped[i] in " \t\r\n":
            i += 1
        present.add(key)
        if i >= n:
            break
        ch = stripped[i]
        if ch == '"':
            raw_val, i, closed = _read_json_string(i)
            str_fields.setdefault(key, _unescape_json_fragment(raw_val))
            if not closed:
                break
        elif ch in "{[":
            depth = 1
            i += 1
            while i < n and depth > 0:
                c = stripped[i]
                if c == '"':
                    _, i, closed = _read_json_string(i)
                    if not closed:
                        return str_fields, present
                    continue
                if c in "{[":
                    depth += 1
                elif c in "}]":
                    depth -= 1
                i += 1
            if depth > 0:
                break
        else:
            while i < n and stripped[i] not in ",}":
                i += 1
    return str_fields, present


def _format_agy_turn(
    top_type,
    raw_content,
    raw_error,
    ts,
    *,
    sanitized=False,
    raw_tool_calls=None,
    has_tool_calls=False,
    has_thinking=False,
    truncated=False,
):
    if top_type == "USER_INPUT":
        body = raw_content.strip() if sanitized else _clean_agy_user_content(raw_content)
        if not body:
            if truncated:
                return _jsonl_turn("user", "用户", "（长消息预览截断，点击查看完整原文）", ts)
            return _jsonl_turn("system", "用户输入（仅元数据/附件）", "仅包含上下文元数据或附件，无对话正文。", ts, is_meta=True)
        return _jsonl_turn("user", "用户", body, ts)
    if top_type == "PLANNER_RESPONSE":
        content = raw_content.strip()
        err = raw_error.strip()
        calls = [
            f"[调用工具 {c.get('name') or 'tool'}] {_compact_tool_args(c.get('args'))}".strip()
            for c in (raw_tool_calls if isinstance(raw_tool_calls, list) else [])
            if isinstance(c, dict)
        ]
        parts = ([content] if content else []) + calls
        if not parts:
            if truncated and has_tool_calls:
                return _jsonl_turn("tool", "工具调用", "（工具调用参数较长，点击查看完整原文）", ts)
            if err:
                return _jsonl_turn("assistant", "助手 · 错误", err, ts)
            if truncated and not has_thinking:
                return _jsonl_turn("assistant", "助手", "（助手回复较长，点击查看完整原文）", ts)
            msg = "（包含较长思考过程，点击查看完整回复）" if truncated else "仅包含内部思考块，无对外回复或工具调用。"
            return _jsonl_turn("system", "助手思考（已过滤）", msg, ts, is_meta=True)
        is_tool_only = not content and bool(calls)
        return _jsonl_turn("tool" if is_tool_only else "assistant", "工具调用" if is_tool_only else "助手", "\n".join(parts), ts)
    if top_type == "GENERIC":
        err = raw_error.strip()
        body = _strip_agy_generic_timestamps(raw_content) or err
        fallback = "（长工具输出预览截断）" if truncated else "（无文本输出）"
        return _jsonl_turn("tool", "工具返回 · 失败" if err else "工具返回", body or fallback, ts)
    if top_type in _AGY_META_TYPE_LABELS:
        body = (raw_content or raw_error).strip() or _AGY_META_TYPE_LABELS[top_type]
        return _jsonl_turn("system", _AGY_META_TYPE_LABELS[top_type], body, ts, is_meta=True)
    return None


def _parse_truncated_jsonl(stripped, sanitized=False):
    """Best-effort parser for byte-truncated JSONL previews (e.g. 512B/2048B windows)."""
    top_fields, top_present = _scan_top_level_json_prefix(stripped)
    agy_ts = top_fields.get("created_at") or top_fields.get("timestamp")
    agy_turn = _format_agy_turn(
        top_fields.get("type") or "",
        top_fields.get("content") or "",
        top_fields.get("error") or "",
        agy_ts,
        sanitized=sanitized,
        has_tool_calls="tool_calls" in top_present,
        has_thinking="thinking" in top_present,
        truncated=True,
    )
    if agy_turn is not None:
        return agy_turn
    fields = {}
    for m in _RE_JSON_STR_FIELD.finditer(stripped):
        fields.setdefault(m.group(1), _unescape_json_fragment(m.group(2)))
    top_type = top_fields.get("type") or fields.get("type") or ""
    ts = top_fields.get("timestamp") or top_fields.get("created_at") or fields.get("timestamp") or fields.get("created_at")
    if top_type == "custom" or top_type in _META_TYPE_LABELS:
        ctype = fields.get("customType") or "custom"
        label = f"扩展状态 · {ctype}" if top_type == "custom" else _META_TYPE_LABELS[top_type]
        summary = fields.get("summary") or fields.get("cwd") or _first_trunc_field(stripped, "text") or ctype
        return _jsonl_turn("system", label, summary, ts, is_meta=True)
    role = fields.get("role")
    if top_type != "message" or role not in ("user", "assistant", "toolResult", "bashExecution", "system", "developer"):
        return None
    text_val = _first_trunc_field(stripped, "text")
    if role in ("system", "developer"):
        return _jsonl_turn("system", "系统指令", text_val or "（系统上下文预览截断）", ts, is_meta=True)
    if role == "user":
        return _jsonl_turn("user", "用户", text_val or "（长消息预览截断，点击查看完整原文）", ts)
    if role == "toolResult":
        tool_name = fields.get("toolName") or "工具"
        suffix = " · 失败" if '"isError":true' in stripped or '"isError": true' in stripped else ""
        return _jsonl_turn("tool", f"工具返回 · {tool_name}{suffix}", text_val or "（长工具输出预览截断，点击查看完整原文）", ts)
    if role == "bashExecution":
        cmd, out = fields.get("command") or "", _first_trunc_field(stripped, "output")
        body = f"$ {cmd}\n{out}".strip() if cmd else out
        return _jsonl_turn("tool", "命令执行", body or "（命令输出较长，点击查看完整原文）", ts)
    if not text_val and '"type":"toolCall"' in stripped:
        name = fields.get("name") or "tool"
        return _jsonl_turn("tool", f"工具调用 · {name}", f"[调用工具 {name}]（参数较长，点击查看完整原文）", ts)
    if not text_val and '"type":"thinking"' in stripped:
        return _jsonl_turn("assistant", "助手", "（包含较长思考过程，点击查看完整回复）", ts)
    return _jsonl_turn("assistant", "助手", text_val or "（助手回复较长，点击查看完整原文）", ts)


def _human_jsonl(text, sanitized=False):
    if not isinstance(text, str) or not text.strip():
        return _jsonl_turn("raw", "原文", "", is_raw=True)
    stripped = text.strip()
    if not stripped.startswith("{"):
        return _jsonl_turn("raw", "文本", stripped)
    try:
        obj = json.loads(stripped)
    except ValueError:
        return _parse_truncated_jsonl(stripped, sanitized=sanitized) or _jsonl_turn("raw", "原始片段", stripped, is_raw=True)
    if not isinstance(obj, dict):
        return _jsonl_turn("raw", "原文", stripped, is_raw=True)
    ts, top_type = obj.get("timestamp"), obj.get("type") or ""
    # Pi session JSONL format
    if top_type == "message" and isinstance(obj.get("message"), dict):
        msg = obj["message"]
        role = msg.get("role") or "assistant"
        if role == "user":
            texts, _ = _extract_pi_blocks(msg.get("content"))
            return _jsonl_turn("user", "用户", "\n".join(texts) or stripped, ts, is_raw=not texts)
        if role == "assistant":
            texts, tool_calls = _extract_pi_blocks(msg.get("content"))
            parts = texts + tool_calls
            if not parts:
                return _jsonl_turn("system", "助手思考（已过滤）", "仅包含内部思考块，无对外回复或工具调用。", ts, is_meta=True)
            is_tool_only = not texts and bool(tool_calls)
            return _jsonl_turn("tool" if is_tool_only else "assistant", "工具调用" if is_tool_only else "助手", "\n".join(parts), ts)
        if role == "toolResult":
            texts, _ = _extract_pi_blocks(msg.get("content"))
            suffix = " · 失败" if msg.get("isError") else ""
            return _jsonl_turn("tool", f"工具返回 · {msg.get('toolName') or '工具'}{suffix}", "\n".join(texts) or "（无文本输出）", ts)
        if role == "bashExecution":
            cmd, out, code = str(msg.get("command") or ""), str(msg.get("output") or ""), msg.get("exitCode")
            body = f"$ {cmd}\n{out}".strip() if cmd else out
            return _jsonl_turn("tool", f"命令执行（exit {code}）" if code is not None else "命令执行", body or stripped, ts, is_raw=not body)
    if top_type == "custom":
        ctype = obj.get("customType") or "custom"
        return _jsonl_turn("system", f"扩展状态 · {ctype}", _compact_tool_args(obj.get("data"), limit=220) or ctype, ts, is_meta=True)
    if top_type in _META_TYPE_LABELS:
        if top_type == "session":
            cwd, sid = obj.get("cwd") or "", obj.get("id") or ""
            info = f"工作目录：{cwd}" + (f" · 会话 {sid[:12]}" if sid else "")
        elif top_type == "model_change":
            info = f"模型：{obj.get('provider') or ''}/{obj.get('modelId') or ''}".strip("/")
        elif top_type == "thinking_level_change":
            info = f"思考深度：{obj.get('thinkingLevel') or 'unknown'}"
        elif top_type == "custom_message":
            info = "\n".join(_extract_pi_blocks(obj.get("content"))[0])
        else:
            info = str(obj.get("summary") or ("上下文已压缩" if top_type == "compaction" else ""))
        return _jsonl_turn("system", _META_TYPE_LABELS[top_type], info or stripped, ts, is_raw=not info, is_meta=True)
    # Antigravity (AGY) transcript JSONL format
    agy_turn = _format_agy_turn(
        top_type,
        str(obj.get("content") or ""),
        str(obj.get("error") or ""),
        obj.get("created_at") or ts,
        sanitized=sanitized,
        raw_tool_calls=obj.get("tool_calls"),
    )
    if agy_turn is not None:
        return agy_turn
    # Codex rollout JSONL format
    payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
    ptype = payload.get("type") or top_type
    if ptype == "user_message":
        return _jsonl_turn("user", "用户", str(payload.get("message") or ""), ts)
    if ptype == "agent_message":
        return _jsonl_turn("assistant", "助手", str(payload.get("message") or ""), ts)
    if ptype == "message":
        r = payload.get("role") or "assistant"
        parts = [str(b["text"]) for b in (payload.get("content") or []) if isinstance(b, dict) and b.get("text")]
        return _jsonl_turn(r, _translate_enum(r), "\n".join(parts) or stripped, ts, is_raw=not parts, is_meta=r in ("system", "developer"))
    if ptype == "function_call":
        return _jsonl_turn("tool", f"工具调用 · {payload.get('name') or 'tool'}", str(payload.get("arguments") or ""), ts)
    if ptype == "function_call_output":
        return _jsonl_turn("tool", "工具返回", str(payload.get("output") or ""), ts)
    if ptype == "session_meta":
        cwd = payload.get("cwd") or ""
        return _jsonl_turn("system", "会话元数据", f"工作目录：{cwd}" if cwd else stripped, ts, is_raw=not cwd, is_meta=True)
    return _jsonl_turn("raw", _translate_enum(ptype) or "原文", stripped, ts, is_raw=True)


async def _enrich_digest_episode_header(backend, result):
    item = result["items"][0]
    detail = item.get("semantic_detail") or {}
    content = detail.get("content")
    if detail.get("state") != "ready" or not content or content.get("kind") != "digest":
        return
    ep_rev = (content.get("value") or {}).get("episode_revision_id")
    if not ep_rev:
        return
    try:
        reply = await backend.read_exact(ep_rev)
        page = reply.get("page") or {}
        if page.get("content_state") == "ready":
            phase = (page.get("fields") or {}).get("phase_contract") or {}
            result["digest_episode"] = {
                "phase_label": phase.get("phase_label"),
                "phase_kind": phase.get("phase_kind"),
                "local_goal": phase.get("local_goal"),
            }
    except BackendError:
        return


def _format_human_applicability(expr):
    if not isinstance(expr, dict) or expr.get("kind") == "always":
        return None
    inner = expr.get("expr") if expr.get("kind") == "constraint" else expr
    if not isinstance(inner, dict):
        return None
    op, field = inner.get("op"), inner.get("field")
    field_label = {"phase_kind": "阶段", "verifier_state": "验证状态"}.get(field, field)
    if op == "eq" and isinstance(inner.get("value"), dict):
        raw = inner["value"].get("value")
        text = _translate_enum(raw) if field in ("phase_kind", "verifier_state") else str(raw)
        return f"{field_label}：{text}"
    if op == "in" and isinstance(inner.get("values"), list):
        vals = [
            _translate_enum(v.get("value")) if field in ("phase_kind", "verifier_state") else str(v.get("value"))
            for v in inner["values"] if isinstance(v, dict)
        ]
        if vals:
            return f"{field_label}：{' / '.join(vals)}"
    return None


async def _resolve_scope_display(backend, scope, frontier):
    if not isinstance(scope, dict):
        return None
    kind = scope.get("kind")
    if kind == "global":
        return "全局"
    if kind == "task":
        tid = scope.get("task_id") or ""
        return f"任务 {_shorten_ref(tid)}" if tid else "任务"
    repo_id = scope.get("repository_instance_id") or scope.get("repository_id")
    if kind not in ("repository", "worktree") or not repo_id:
        return _translate_enum(kind) if kind else None
    prefix = "工作树" if kind == "worktree" else "仓库"
    try:
        scopes_res = await read_scopes(backend, None, frontier=None, limit=64)
        if scopes_res.get("kind") == "scopes":
            for entry in scopes_res["page"].get("items") or []:
                if (entry.get("selection") or {}).get("repository_id") == repo_id and entry.get("label"):
                    return f"{prefix}：{entry['label']}"
    except (BackendError, KeyError, TypeError, AttributeError):
        pass
    return f"{prefix}：{_shorten_ref(repo_id)}"


async def _enrich_source_digests(backend, evidence_refs, frontier):
    digest_refs = [r for r in (evidence_refs or []) if isinstance(r, str) and r.startswith("sdig:")][:4]
    if not digest_refs or frontier is None:
        return []

    async def _load_one(digest_ref):
        try:
            d_res = await read_record_detail(backend, digest_ref, frontier, digest_ref, "semantic_digest")
            if d_res.get("kind") != "detail" or not d_res.get("items"):
                return None
            d_detail = d_res["items"][0].get("semantic_detail") or {}
            if d_detail.get("state") != "ready" or not d_detail.get("content"):
                return None
            digest = d_detail["content"]["value"]
            ep_label = None
            ep_rev = digest.get("episode_revision_id")
            if ep_rev:
                ep_reply = await backend.read_exact(ep_rev)
                ep_page = ep_reply.get("page") or {}
                if ep_page.get("content_state") == "ready":
                    ep_label = ((ep_page.get("fields") or {}).get("phase_contract") or {}).get("phase_label")
            return {
                "digest_id": digest_ref,
                "episode_label": ep_label,
                "created_at_us": digest.get("created_at_us"),
            }
        except (BackendError, KeyError, TypeError, AttributeError):
            return None

    loaded = await asyncio.gather(*(_load_one(ref) for ref in digest_refs))
    return [entry for entry in loaded if entry is not None]


async def _enrich_semantic_context(backend, result, *, scope=None, evidence_refs=None, frontier=None):
    scope_display, source_digests = await asyncio.gather(
        _resolve_scope_display(backend, scope, frontier),
        _enrich_source_digests(backend, evidence_refs, frontier),
    )
    if scope_display:
        result["scope_display"] = scope_display
    if source_digests:
        result["source_digests"] = source_digests


async def _enrich_work_episode_detail(backend, result, frontier):
    item = result["items"][0]
    detail = item.get("semantic_detail") or {}
    content = detail.get("content")
    if detail.get("state") != "ready" or not content or content.get("kind") != "work_episode":
        return
    episode = content["value"]
    _, identity = result["read_boundary"]
    digest_refs = (episode.get("semantic_digest_refs") or [])[:4]
    obs_refs = (episode.get("source_observation_refs") or [])[:24]
    sem = asyncio.Semaphore(6)

    async def _read_digest(digest_ref):
        try:
            async with sem:
                d_res = await read_record_detail(
                    backend, digest_ref, frontier, digest_ref, "semantic_digest", data_identity=identity,
                )
            if d_res.get("kind") == "detail" and d_res.get("items"):
                d_detail = d_res["items"][0].get("semantic_detail") or {}
                if d_detail.get("state") == "ready" and d_detail.get("content"):
                    return d_detail["content"]["value"]
        except BackendError:
            return None
        return None

    async def _read_turn(obs_ref):
        try:
            async with sem:
                reply = await backend.read_source_window(
                    obs_ref, obs_ref, {"offset": 0, "length": 2048}, identity, field="presentation",
                )
            if reply.get("kind") != "source_window":
                return None
            page = reply["page"]
            if page.get("content_state") != "ready" or not page.get("window"):
                return None
            window = page["window"]
            parsed = _human_jsonl(window["text"])
            if parsed.get("is_meta") and parsed.get("role") == "system":
                return None
            return {
                "obs_ref": obs_ref,
                "parsed": parsed,
                "truncated": window["end"] < window["total_bytes"],
            }
        except BackendError:
            return None

    digest_results, turn_results = await asyncio.gather(
        asyncio.gather(*(_read_digest(ref) for ref in digest_refs)),
        asyncio.gather(*(_read_turn(ref) for ref in obs_refs)),
    )
    digests = [d for d in digest_results if d is not None]
    turns = [t for t in turn_results if t is not None]
    if digests:
        result["episode_digests"] = digests
    if turns:
        result["episode_turns"] = turns


def valid_ref(value, optional=False):
    return (
        optional
        and value is None
        or isinstance(value, str)
        and 0 < len(value) <= 4096
        and not any(ord(char) < 32 for char in value)
    )


async def serve(socket_path, config_hash, build_id, port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    backend = Backend(socket_path, config_hash, build_id)
    try:
        health = await backend.health()
        if health.get("effective_config_hash") != config_hash:
            raise BackendError("inactive_configuration")
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", port))
        listener.listen(16)
        listener.setblocking(False)
        host = f"127.0.0.1:{listener.getsockname()[1]}"
        app = App(backend, host)
        config = uvicorn.Config(
            app,
            http=BoundedHTTP,
            loop="asyncio",
            ws="none",
            workers=1,
            lifespan="off",
            access_log=False,
            server_header=False,
            date_header=False,
            log_level="warning",
            timeout_keep_alive=15,
            h11_max_incomplete_event_size=16_384,
        )
        print(f"WebUI: {app.origin}/", flush=True)
        await uvicorn.Server(config).serve(sockets=[listener])
    finally:
        listener.close()
        backend.close()


def run(socket_path, config_hash, build_id, port):
    asyncio.run(serve(socket_path, config_hash, build_id, port))
