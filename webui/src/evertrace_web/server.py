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
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response
import uvicorn
import orjson
from uvicorn.protocols.http.h11_impl import H11Protocol

from .backend import (
    Backend, BackendError, _decode, _request_id, _valid_uuid7 as _uuid7,
    parse_frontier, valid_hex64, valid_procedure_usage_cursor, verify_peer,
)
from .jobs import read_job, read_jobs
from .comparison import read_comparison
from .research import read_research_comparison
from .review import core_review_atom_refs, draft_changes, read_base_comparison, read_core_review_pair, review_item
from .compiled import read_compiled
from .usage import (
    SUPPORT_DETAIL_KINDS, USAGE_DETAIL_KINDS, read_procedure_detail, read_recall_trace, read_support_detail, read_usage_detail,
)
from .content import DETAIL_KINDS, NATIVE_DETAIL_KINDS, read_record_content, read_record_detail, read_source_content
from .sources import (
    read_attempt_verifiers, read_revisions, read_source_archive, read_source_catalog, read_source_detail, read_source_links,
)
from .scopes import read_scopes
from .memories import _body as _memory_preview_body, read_memories, read_overview
from .search import CONTEXT_FIELDS, CURSOR_BYTES, DEFAULTS as SEARCH_DEFAULTS, OPTIONS as SEARCH_OPTIONS, read_search
from .system import read_system_overview, submit_host_check, submit_repository_access, submit_session_import_admin
from .configuration import precheck_toml_draft, read_config_view, submit_config_reload, submit_config_write
from .maintenance import (
    lookup_management_outcome, read_forget_preview, read_purge_preview, submit_forget_object,
    submit_maintenance_job, submit_purge_repository, submit_recovery_apply,
)
from .exports import download_export_file, read_export_files, submit_export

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
    "Connection": "close",
}
STATIC = {
    "/styles.css": ("styles.css", "text/css"),
    "/app.js": ("app.js", "text/javascript"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}
for name in (
    "IBMPlexSans-Regular.ttf",
    "IBMPlexSans-Medium.ttf",
    "IBMPlexSans-Semibold.ttf",
    "IBMPlexMono-Regular.ttf",
    "IBMPlexMono-Medium.ttf",
):
    STATIC[f"/assets/fonts/{name}"] = (f"assets/fonts/{name}", "font/ttf")
for name in ("ibmplexsans-OFL.txt", "ibmplexmono-OFL.txt"):
    STATIC[f"/assets/fonts/{name}"] = (f"assets/fonts/{name}", "text/plain")


class BoundedHTTP(H11Protocol):
    """Apply limits before ASGI starts, including an incomplete HTTP header."""

    def connection_made(self, transport):
        self.transport = transport
        self.web_deadline = None
        if len(self.connections) >= 16:
            transport.close()
            return
        super().connection_made(transport)
        self.web_deadline = self.loop.call_later(10, transport.close)

    def connection_lost(self, exc):
        if getattr(self, "web_deadline", None) is not None:
            self.web_deadline.cancel()
        super().connection_lost(exc)


class App:
    def __init__(self, backend, host):
        self.backend = backend
        self.host = host
        self.origin = f"http://{host}"
        self.cookie = f"evertrace_web_{host.rsplit(':', 1)[1]}"
        self.capability = secrets.token_hex(32)
        self.bootstrap_deadline = time.monotonic() + 120
        self.session = None
        self.templates = Environment(
            loader=FileSystemLoader(str(ROOT / "templates")),
            autoescape=select_autoescape(("html",)),
            undefined=StrictUndefined,
            cache_size=8,
            auto_reload=False,
        )
        self.templates.filters["pretty"] = lambda value: orjson.dumps(
            value, option=orjson.OPT_INDENT_2
        ).decode()
        self.templates.filters["field_value"] = display_field_value
        self.templates.filters["local_time"] = _format_local_time
        self.templates.filters["short_ref"] = _shorten_ref
        self.templates.filters["human_jsonl"] = _human_jsonl
        self.templates.filters["zh_enum"] = _translate_enum
        self.templates.filters["human_prose"] = _format_human_prose
        self.templates.filters["clean_search_hit"] = _clean_search_hit
        self.templates.filters["wbr_snake"] = _wbr_snake

    def authenticated(self, request, touch=False):
        current = self.session
        if current is None:
            return False
        now = time.monotonic()
        if now - current["started"] >= 8 * 3600 or now - current["seen"] >= 15 * 60:
            self.session = None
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
        async def enrich_one(row):
            item = dict(row)
            if row.get("object_kind") != "revision_proposal_revision" or not row.get("current_revision_id"):
                return item
            try:
                page = (await self.backend.read_exact(row["current_revision_id"]))["page"]
                if page.get("content_state") == "ready" and isinstance(page.get("fields"), dict):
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
        slow_route = scope.get("path") in ("/api/export", "/api/export-download", "/api/recovery-apply", "/api/host-check")
        deadline = loop.time() + (36 if slow_route else 5)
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
        if (
            request.headers.get("host") != self.host
            or request.headers.get("origin", self.origin) != self.origin
        ):
            return JSONResponse({"error": "wrong_origin"}, status_code=403)
        if request.method not in ("GET", "POST"):
            return Response(status_code=405)
        path = request.url.path
        if request.method == "GET" and path == "/":
            return HTMLResponse(self.templates.get_template("index.html").render(
                search_options=SEARCH_OPTIONS, search_defaults=SEARCH_DEFAULTS, search_context_fields=CONTEXT_FIELDS,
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
            return FileResponse(file, media_type=content_type)
        if not path.startswith("/api/"):
            return Response(status_code=404)
        if request.headers.get("x-evertrace-web") != "1":
            return JSONResponse({"error": "web_header_required"}, status_code=403)
        expected_method = {
            "/api/session": "GET",
            "/api/status": "GET",
            "/api/bootstrap": "POST",
            "/api/logout": "POST",
            "/api/read": "POST",
            "/api/search": "POST",
            "/api/proposal-accept": "POST",
            "/api/proposal-acceptance-result": "POST",
            "/api/proposal-disposition": "POST",
            "/api/proposal-disposition-result": "POST",
            "/api/proposal-support-replace": "POST",
            "/api/proposal-support-replace-result": "POST",
            "/api/proposal-support-deprecate": "POST",
            "/api/proposal-support-deprecate-result": "POST",
            "/api/negative-revision": "POST",
            "/api/negative-revision-result": "POST",
            "/api/negative-review": "POST",
            "/api/negative-review-result": "POST",
            "/api/procedure-suspend": "POST",
            "/api/procedure-suspend-result": "POST",
            "/api/mark-new-attempt": "POST",
            "/api/mark-new-attempt-result": "POST",
            "/api/resolve-competing": "POST",
            "/api/resolve-competing-result": "POST",
            "/api/proposal-correction": "POST",
            "/api/proposal-correction-result": "POST",
            "/api/proposal-creation": "POST",
            "/api/proposal-creation-result": "POST",
            "/api/session-import-admin": "POST",
            "/api/repository-access": "POST",
            "/api/forget-object": "POST",
            "/api/purge-repository": "POST",
            "/api/maintenance-job": "POST",
            "/api/recovery-apply": "POST",
            "/api/config-precheck": "POST",
            "/api/config-write": "POST",
            "/api/config-reload": "POST",
            "/api/export": "POST",
            "/api/export-download": "POST",
            "/api/host-check": "POST",
            "/api/management-result": "POST",
        }.get(path)
        if expected_method is None:
            return Response(status_code=404)
        if request.method != expected_method:
            return Response(status_code=405)
        payload = None
        if request.method == "POST":
            if (
                request.headers.get("origin") != self.origin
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
        if path == "/api/bootstrap":
            supplied = payload.get("token")
            if (
                set(payload) != {"token"}
                or not isinstance(supplied, str)
                or self.capability is None
                or time.monotonic() >= self.bootstrap_deadline
                or not hmac.compare_digest(supplied, self.capability)
            ):
                return JSONResponse({"error": "invalid_capability"}, status_code=403)
            now = time.monotonic()
            self.capability = None
            self.session = {
                "token": secrets.token_hex(32),
                "csrf": secrets.token_hex(32),
                "started": now,
                "seen": now,
            }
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
        if path == "/api/session":
            return JSONResponse({"csrf": current["csrf"]})
        if path == "/api/logout":
            if payload:
                return JSONResponse({"error": "invalid_body"}, status_code=400)
            self.session = None
            response = JSONResponse({"closed": True})
            response.delete_cookie(self.cookie, httponly=True, samesite="strict", path="/")
            return response
        try:
            if path in ("/api/proposal-correction", "/api/proposal-correction-result",
                        "/api/proposal-creation", "/api/proposal-creation-result"):
                submit = not path.endswith("-result")
                creation = path.startswith("/api/proposal-creation")
                fields = {"request_id", "scope"} if creation else {"request_id", "atom_id", "base_revision_id"}
                if submit:
                    fields.update(("frontier", "content"))
                    if creation:
                        fields.add("kind")
                if set(payload) != fields or not _uuid7(payload["request_id"]):
                    raise BackendError("invalid_input")
                kind = payload.get("kind")
                if creation:
                    _, scope = proposal_creation_scope(payload["scope"])
                    target = {"scope": scope}
                    if submit and kind not in ("constraint", "claim"):
                        raise BackendError("invalid_input")
                else:
                    atom, revision = payload["atom_id"], payload["base_revision_id"]
                    if not isinstance(atom, str) or not atom.startswith("atom:") or not _uuid7(atom[5:]) or not _uuid7(revision):
                        raise BackendError("invalid_input")
                    target = {"atom_id": atom, "base_revision_id": revision}
                frontier = parse_frontier(payload["frontier"]) if submit else None
                content = proposal_atom_edit(payload["content"]) if submit else None
                if frontier == 0:
                    raise BackendError("invalid_input")
                try:
                    data = await self.backend.web_atom_authoring(payload["request_id"], target, frontier=frontier, content=content, kind=kind)
                except BackendError:
                    data = {"status": "unknown"}
            elif path in ("/api/negative-revision", "/api/negative-revision-result",
                          "/api/negative-review", "/api/negative-review-result"):
                fields = {"request_id", "negative_evidence_id", "review_revision", "frontier"}
                if path.startswith("/api/negative-review"):
                    fields.add("decision")
                if set(payload) != fields:
                    raise BackendError("invalid_input")
                negative, review = payload["negative_evidence_id"], payload["review_revision"]
                frontier, decision = parse_frontier(payload["frontier"]), payload.get("decision")
                if (not frontier or not _uuid7(payload["request_id"]) or not _uuid7(review)
                    or not isinstance(negative, str) or not negative.startswith("pneg:") or not _uuid7(negative[5:])
                    or "decision" in fields and decision not in ("resolve_as_ineffective", "dismiss_attribution", "confirm_harm")):
                    raise BackendError("invalid_input")
                try:
                    data = await self.backend.web_negative_action(payload["request_id"], negative, review, frontier,
                        decision=decision, lookup=path.endswith("-result"))
                except BackendError:
                    data = {"status": "unknown"}
            elif path in ("/api/resolve-competing", "/api/resolve-competing-result"):
                if set(payload) != {"request_id", "group_revision", "attempt_id", "frontier"}:
                    raise BackendError("invalid_input")
                request_id, group = payload["request_id"], payload["group_revision"]
                frontier, attempt = parse_frontier(payload["frontier"]), payload["attempt_id"]
                if (not frontier or not _uuid7(request_id) or not _uuid7(group)
                    or not isinstance(attempt, str) or not attempt.startswith("att:") or not _uuid7(attempt[4:])):
                    raise BackendError("invalid_input")
                try:
                    data = await self.backend.web_competing(request_id, group, attempt, frontier, lookup=path.endswith("-result"))
                except BackendError:
                    data = {"status": "unknown"}
            elif path in ("/api/procedure-suspend", "/api/procedure-suspend-result",
                          "/api/mark-new-attempt", "/api/mark-new-attempt-result"):
                if set(payload) != {"request_id", "revision", "frontier"} or not all(
                    _uuid7(payload[key]) for key in ("request_id", "revision")
                ):
                    raise BackendError("invalid_input")
                frontier = parse_frontier(payload["frontier"])
                if not frontier:
                    raise BackendError("invalid_input")
                action = (self.backend.web_mark_new_attempt if path.startswith("/api/mark-new-attempt")
                          else self.backend.web_procedure_suspend)
                try:
                    data = await action(payload["request_id"], payload["revision"], frontier, lookup=path.endswith("-result"))
                except BackendError:
                    data = {"status": "unknown"}
            elif path in ("/api/proposal-support-replace", "/api/proposal-support-replace-result"):
                if set(payload) != {"request_id", "validation_revision", "frontier", "support_revisions"}:
                    raise BackendError("invalid_input")
                validation, request_id = payload["validation_revision"], payload["request_id"]
                frontier, refs = parse_frontier(payload["frontier"]), payload["support_revisions"]
                if (not _uuid7(request_id) or not _uuid7(validation) or not frontier or not isinstance(refs, list)
                    or not 1 <= len(refs) <= 16 or not all(_uuid7(ref) for ref in refs) or refs != sorted(set(refs))):
                    raise BackendError("invalid_input")
                try:
                    data = await self.backend.web_support_replace(request_id, validation, frontier, refs,
                        lookup=path.endswith("-result"))
                except BackendError:
                    data = {"status": "unknown"}
            elif path in ("/api/proposal-support-deprecate", "/api/proposal-support-deprecate-result"):
                fields = {"request_id", "validation_revision", "frontier"}
                submit = path == "/api/proposal-support-deprecate"
                if submit:
                    fields.add("reason")
                if set(payload) != fields or not _uuid7(payload["request_id"]) or not _uuid7(payload["validation_revision"]):
                    raise BackendError("invalid_input")
                frontier = parse_frontier(payload["frontier"])
                reason = payload.get("reason")
                if not frontier or submit and (not isinstance(reason, str) or not reason.strip()
                                              or len(reason.encode("utf-8")) > 2048 or "\0" in reason):
                    raise BackendError("invalid_input")
                try:
                    data = await self.backend.web_support_deprecate(
                        payload["request_id"], payload["validation_revision"], frontier, reason=reason,
                    )
                except BackendError:
                    data = {"status": "unknown"}
            elif path in ("/api/proposal-accept", "/api/proposal-acceptance-result",
                        "/api/proposal-disposition", "/api/proposal-disposition-result"):
                fields = {"request_id", "proposal_id", "revision", "frontier", "review_digest"}
                disposition = path.startswith("/api/proposal-disposition")
                if disposition:
                    fields.add("decision")
                edit_fields = payload.keys() & PROPOSAL_EDIT_FIELDS.keys() if path == "/api/proposal-accept" else set()
                reauthorize = path == "/api/proposal-accept" and payload.get("reauthorize") is True
                if reauthorize and not edit_fields:
                    fields.add("reauthorize")
                keep = payload.get("keep_core_atom")
                if path == "/api/proposal-accept" and not edit_fields and not reauthorize and _uuid7(keep):
                    fields.add("keep_core_atom")
                if len(edit_fields) > 1 or set(payload) != fields | edit_fields or not _uuid7(payload["request_id"]):
                    raise BackendError("invalid_input")
                proposal, revision = proposal_coordinates(payload["proposal_id"], payload["revision"])
                frontier = parse_frontier(payload["frontier"])
                digest = proposal_digest(payload["review_digest"])
                decision = proposal_disposition(payload["decision"]) if disposition else None
                edit = {key: PROPOSAL_EDIT_FIELDS[key](payload[key]) for key in edit_fields}
                if frontier == 0:
                    raise BackendError("invalid_input")
                try:
                    data = await self.backend.web_proposal_action(
                        payload["request_id"], proposal, revision, frontier, digest,
                        lookup=path.endswith("-result"), decision=decision, edit=edit, reauthorize=reauthorize, keep_core_atom=keep,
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
            elif path == "/api/purge-repository":
                data = await _run_uncertain_on_transport(
                    submit_purge_repository(self.backend, payload), payload.get("request_id")
                )
            elif path == "/api/maintenance-job":
                data = await _run_uncertain_on_transport(
                    submit_maintenance_job(self.backend, payload), payload.get("request_id")
                )
            elif path == "/api/recovery-apply":
                data = await _run_uncertain_on_transport(
                    submit_recovery_apply(self.backend, payload), payload.get("request_id")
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
                downloaded = await download_export_file(self.backend, payload)
                if self.session is not current or not self.authenticated(request):
                    return JSONResponse({"error": "session_expired"}, status_code=401)
                return Response(
                    content=downloaded["content"],
                    media_type=downloaded["media_type"],
                    headers={
                        "Content-Disposition": f'attachment; filename="{downloaded["file_name"]}"',
                    },
                )
            elif path == "/api/host-check":
                data = await submit_host_check(self.backend, payload)
            elif path == "/api/management-result":
                data = await lookup_management_outcome(self.backend, payload)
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
                        "范围不存在、已移除或当前不可用；这不表示记忆数量为零。"
                        if not result["scope_available"]
                        else "这些条件下没有条目；可以清除筛选。"
                        if result["total_count"]
                        else "当前范围没有可列出的元数据记录。"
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
            elif payload.get("kind") == "compiled" and not (
                set(payload) - {"kind", "query", "expected_frontier", "after"}
            ):
                frontier = parse_frontier(payload.get("expected_frontier"), optional=True)
                after = payload.get("after")
                if not valid_ref(after, optional=True):
                    return JSONResponse({"error": "invalid_read"}, 400)
                result = await read_compiled(self.backend, payload.get("query"), frontier, after)
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    page = result["page"]
                    template = "compiled_list.html" if page["kind"] == "directory" else "compiled_entries.html"
                    data = {
                        "kind": page["kind"], "html": self.templates.get_template(template).render(page=page),
                        "frontier": str(page["frontier"]), "query": page["query"],
                        "scope_available": page["scope_available"], "complete": page["complete"],
                        "matching_count": str(page["matching_count"]) if page["matching_count"] is not None else None,
                        "next_cursor": page["next_cursor"],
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
                result = await read_jobs(self.backend, after, frontier)
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    data = {
                        "html": self.templates.get_template("jobs.html").render(jobs=result["records"]),
                        "frontier": str(result["frontier"]),
                        "next_cursor": result["next_cursor"],
                        "count": len(result["records"]),
                        "total_count": result["total_count"],
                        "degraded": False,
                    }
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
                            page=page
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
                result = await read_source_catalog(self.backend, payload.get("query"), after, frontier, payload.get("limit", 32))
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    page = result["page"]
                    selected = (
                        page["entries"][0]
                        if page["query"]["source_instance_id"] is not None
                        and len(page["entries"]) == 1
                        else None
                    )
                    data = {
                        "html": self.templates.get_template("source_catalog.html").render(
                            groups=page["groups"], state=page["state"]
                        ),
                        "detail_html": self.templates.get_template(
                            "source_catalog_detail.html"
                        ).render(item=selected),
                        "query": page["query"],
                        "frontier": str(page["frontier"]),
                        "next_cursor": page["next_cursor"],
                        "count": len(page["entries"]),
                        "state": page["state"],
                        "matching_count": str(page["matching_count"]) if page["matching_count"] is not None else None,
                        "count_basis": page["count_basis"],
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
            elif payload.get("kind") == "research_compare" and set(payload) == {"kind", "query", "frontier", "after"}:
                if payload["after"] is not None:
                    return JSONResponse({"error": "invalid_read"}, 400)
                result = await read_research_comparison(self.backend, payload["query"], parse_frontier(payload["frontier"]))
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    page = result["comparison"]
                    data = {"html": self.templates.get_template("research_comparison.html").render(comparison=page),
                        "frontier": str(page["frontier"]), "next_cursor": None, "status": "ready"}
            elif payload.get("kind") == "compare" and set(payload) == {
                "kind",
                "query",
                "frontier",
                "after",
            }:
                frontier = parse_frontier(payload["frontier"])
                if not valid_ref(payload["after"], optional=True):
                    return JSONResponse({"error": "invalid_read"}, 400)
                result = await read_comparison(self.backend, payload["query"], frontier, payload["after"])
                if result["kind"] == "conflict":
                    data = {"conflict": True}
                else:
                    comparison = result["comparison"]
                    data = {
                        "html": self.templates.get_template("comparison.html").render(
                            comparison=comparison
                        ),
                        "frontier": str(comparison["frontier"]),
                        "next_cursor": comparison["next_cursor"],
                        "status": comparison["status"],
                    }
            elif payload.get("kind") == "recall_trace" and set(payload) == {
                "kind", "reference", "revision", "request_id", "after"
            }:
                if not valid_ref(payload["reference"]) or not valid_ref(payload["revision"]):
                    return JSONResponse({"error":"invalid_read"}, 400)
                result = await read_recall_trace(self.backend, payload["reference"], payload["revision"],
                                                 payload["request_id"], payload["after"])
                if result["kind"] == "conflict":
                    data = {"conflict":True}
                else:
                    page = result["page"]
                    data = {"html":self.templates.get_template("recall_trace.html").render(page=page),
                            "state":page["state"], "history_state":page["history_state"],
                            "next_cursor":page["next_cursor"], "previous_cursor":None, "text":""}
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
                    data = {"html": self.templates.get_template("proposal_creation.html").render(
                        reference=reference, scope=scope, frontier=frontier, request_id=_request_id())}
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
                elif (candidate := result.get(edit_key + "_preview")) is not None and result["confirmation_digest"]:
                    original_proposal = result["review"]["proposal"]
                    original = original_proposal["payload"]["value"]["draft"]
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
                elif with_usage:
                    result = await read_procedure_detail(self.backend, payload["reference"], frontier, payload["revision"], usage_after)
                elif payload["object_kind"] in DETAIL_KINDS and (
                    surface == "explorer" or payload["object_kind"] in NATIVE_DETAIL_KINDS
                ):
                    reader = read_record_detail
                    if payload["object_kind"] in USAGE_DETAIL_KINDS:
                        reader = read_usage_detail
                    elif payload["object_kind"] in SUPPORT_DETAIL_KINDS:
                        reader = read_support_detail
                    result = await reader(self.backend, payload["reference"], frontier,
                        payload["revision"], payload["object_kind"])
                    if (kind == "competing_attempt_group" and result.get("items")
                        and self.backend.confirmation_channel is not None):
                        item = result["items"][0]
                        group = item["semantic_detail"]["content"]
                        if group and group["value"]["resolution_status"] in ("open", "unresolved"):
                            body_frontier, _ = result["read_boundary"]
                            choices = await self.backend.web_competing_choices(item["revision_ref"], body_frontier)
                            if choices:
                                result["competing_selection"] = {"frontier": str(body_frontier), "choices": choices}
                    if kind == "attempt" and result.get("items"):
                        item = result["items"][0]
                        attempt = item["semantic_detail"]["content"]
                        if attempt and any(_uuid7(pin) for pin in attempt["value"]["parent_verification_refs"]):
                            verifiers = await read_attempt_verifiers(self.backend, result)
                            if verifiers is None:
                                result = {"kind": "conflict"}
                            else:
                                attempt["verifier_results"] = verifiers
                        if result.get("items") and attempt and self.backend.confirmation_channel is not None:
                            body_frontier, _ = result["read_boundary"]
                            if await self.backend.web_mark_new_attempt_available(item["revision_ref"], body_frontier):
                                result["mark_new_frontier"] = body_frontier
                    if surface == "explorer" and payload["object_kind"] == "atom_revision" and result.get("items"):
                        item = result["items"][0]
                        atom = (item["semantic_detail"].get("content") or {}).get("value")
                        if (atom and atom["lifecycle_status"] == "active" and atom["scope"]["kind"] in ("task", "repository")):
                            body_frontier, identity = result["read_boundary"]
                            alias = await self.backend.read_record_window(item["object_ref"], None, data_identity=identity)
                            page = alias.get("page", {})
                            if (page.get("content_state") == "ready"
                                and page["selection"]["revision_ref"] == item["revision_ref"]
                                and page["state"]["frontier"] == body_frontier):
                                result["correction_frontier"] = body_frontier
                else:
                    raise BackendError("invalid_input")
                if (surface == "explorer" and kind == "procedure_revision" and result.get("items")
                    and self.backend.confirmation_channel is not None):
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
            elif payload.get("kind") == "repository_access" and set(payload) == {"kind"}:
                data = await self.backend.repository_access_overview(limit=64)
            elif payload.get("kind") == "config" and set(payload) == {"kind"}:
                data = await read_config_view(self.backend)
            elif payload.get("kind") == "forget_preview":
                data = await read_forget_preview(self.backend, payload)
            elif payload.get("kind") == "purge_preview":
                data = await read_purge_preview(self.backend, payload)
            elif payload.get("kind") == "export_files":
                data = await read_export_files(self.backend, payload)
            elif payload.get("kind") == "management_outcome" and set(payload) == {"kind", "request_id", "query"}:
                data = await lookup_management_outcome(self.backend, {"request_id": payload["request_id"], "query": payload["query"]})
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
        if error.code in ("invalid_input", "conflict", "untrusted", "maintenance_mode"):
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
    mark_new_frontier = result.get("mark_new_frontier")
    competing_selection = result.get("competing_selection")
    negative_requests = (
        {choice["decision"]: _request_id() for choice in content["review_evidence"]["choices"]}
        if content and content.get("negative_review_frontier") else {}
    )
    return {
        "html": templates.get_template(template).render(items=result["items"], surface=surface,
            frontier=result.get("frontier"), confirmation_digest=result.get("confirmation_digest"),
            core_anchor=result.get("core_anchor"), core_review_pair=result.get("core_review_pair"),
            base_comparison=result.get("base_comparison"), usage_continuing=result.get("usage_continuing", False),
            usage_loaded="procedure_usage" in result, procedure_usage=result.get("procedure_usage"),
            acceptance_request_id=_request_id() if result.get("web_accept_available") else None,
            disposition_request_id=_request_id() if result.get("web_disposition_available") else None,
            web_edit_available=result.get("web_edit_available", False), web_support_repair=result.get("web_support_repair", False),
            correction_frontier=correction_frontier, correction_request_id=_request_id() if correction_frontier else None,
            suspend_frontier=suspend_frontier, suspend_request_id=_request_id() if suspend_frontier else None,
            mark_new_frontier=mark_new_frontier, mark_new_request_id=_request_id() if mark_new_frontier else None,
            competing_selection=competing_selection, competing_request_id=_request_id() if competing_selection else None,
            negative_requests=negative_requests,
            support_replace_request_id=_request_id() if result.get("support_actions", {}).get("replace") else None,
            support_deprecate_request_id=_request_id() if result.get("support_actions", {}).get("deprecate") else None),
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


_ENUM_LABELS = {
    "active": "活跃", "active_probationary": "试用中", "active_stable": "已稳定",
    "review_hold": "待复核", "suspended": "已停用", "rolled_back": "已回滚",
    "superseded": "已被替代", "deprecated": "已弃用", "immutable": "不可变",
    "derived": "派生摘要", "not_applicable": "不适用", "unverified": "未验证",
    "supported": "有支持", "disputed": "有争议", "refuted": "已反驳",
    "user_explicit": "用户明确授权", "project_policy": "项目策略",
    "objective_evidence": "客观证据", "agent_inferred": "模型归纳", "imported_claim": "导入声明",
    "pending": "待审核", "accepted": "已接受", "rejected": "已拒绝", "deferred": "已延期",
    "manual_required": "需人工确认", "auto_eligible": "可自动接受", "blocked": "已拦截",
    "create": "新建", "replace": "替换", "merge": "合并", "split": "拆分", "deprecate": "弃用",
    "procedure": "方法", "atom": "记忆", "core_membership": "长期规则",
    "workflow": "工作流", "guardrail": "护栏", "checklist": "检查清单", "playbook": "手册",
    "complete": "完整", "partial": "部分", "unknown": "未知", "opaque": "不可解析",
    "user": "用户", "assistant": "助手", "tool": "工具", "system": "系统", "host": "宿主", "imported": "导入",
    "message": "对话消息", "tool_call": "工具调用", "tool_result": "工具结果", "intent": "工具意图",
    "ambiguous": "归属待定", "verified": "已核验", "exact": "精确归属",
    "valid": "有效", "insufficient": "支持不足", "invalidated": "已失效", "revalidation_pending": "待复验",
    "user_statement": "用户原话", "agent_claim": "助手陈述", "observed": "客观观察",
    "completed": "正常完成", "unsupported": "不支持", "budget_exhausted": "预算不足",
    "stale_generation": "版本已过期", "source_unavailable": "来源不可用",
    "inventory_missing": "缺少库存快照", "historical_capture_unobserved": "历史未观测",
    "natural_execution_unobserved": "自然执行未观测",
    "revision_proposal_revision": "待审提案修订", "semantic_digest": "会话摘要",
    "procedure_revision": "正式方法", "atom_revision": "记忆条目",
    "source_observation": "来源观察", "source_receipt": "来源回执",
    "proposal": "方法提案", "none": "无", "available": "可执行",
    "repository": "仓库", "worktree": "工作树", "task": "任务",
    "session_import_v1": "导入会话", "message_normalize_v1": "消息归一化",
    "semantic_synthesis_v1": "语义摘要生成", "procedure_review_v1": "方法提案生成",
}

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


def _format_local_time(value, seconds=False):
    if value is None:
        return "未记录"
    try:
        us = int(value)
        fmt = "%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M"
        return datetime.fromtimestamp(us / 1_000_000).strftime(fmt)
    except (ValueError, TypeError, OverflowError, OSError):
        return str(value)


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


def _extract_json_string_field(raw, field):
    needle = f'"{field}": "'
    idx = raw.find(needle)
    if idx < 0:
        needle = f'"{field}":"'
        idx = raw.find(needle)
    if idx < 0:
        return None
    pos = idx + len(needle)
    chars, escaped = [], False
    while pos < len(raw) and len(chars) < 1200:
        ch = raw[pos]
        pos += 1
        if escaped:
            chars.append({"n": "\n", "t": "\t", "r": "", '"': '"', "\\": "\\"}.get(ch, ch))
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == '"':
            break
        else:
            chars.append(ch)
    return "".join(chars).strip() or None


def _human_jsonl(text):
    if not isinstance(text, str) or not text.strip():
        return {"role": "raw", "label": "原文", "text": "", "timestamp": None, "is_raw": True}
    stripped = text.strip()
    if not stripped.startswith("{"):
        return {"role": "raw", "label": "文本", "text": stripped, "timestamp": None, "is_raw": False}
    try:
        obj = json.loads(stripped)
    except ValueError:
        role, label = "raw", "原始片段"
        if '"user_message"' in stripped or '"role": "user"' in stripped:
            role, label = "user", "用户"
        elif '"agent_message"' in stripped or '"role": "assistant"' in stripped:
            role, label = "assistant", "助手"
        elif '"function_call"' in stripped or '"function_call_output"' in stripped:
            role, label = "tool", "工具"
        body = (
            _extract_json_string_field(stripped, "message")
            or _extract_json_string_field(stripped, "text")
            or _extract_json_string_field(stripped, "output")
            or _extract_json_string_field(stripped, "arguments")
            or stripped
        )
        return {"role": role, "label": label, "text": body, "timestamp": None, "is_raw": body == stripped}
    if not isinstance(obj, dict):
        return {"role": "raw", "label": "原文", "text": stripped, "timestamp": None, "is_raw": True}
    ts = obj.get("timestamp")
    payload = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
    ptype = payload.get("type") or obj.get("type") or ""
    if ptype == "user_message":
        return {"role": "user", "label": "用户", "text": str(payload.get("message") or ""), "timestamp": ts, "is_raw": False}
    if ptype == "agent_message":
        return {"role": "assistant", "label": "助手", "text": str(payload.get("message") or ""), "timestamp": ts, "is_raw": False}
    if ptype == "message":
        r = payload.get("role") or "assistant"
        parts = []
        for block in payload.get("content") or []:
            if isinstance(block, dict) and block.get("text"):
                parts.append(str(block["text"]))
        return {
            "role": r, "label": _translate_enum(r),
            "text": "\n".join(parts) or stripped, "timestamp": ts, "is_raw": not parts,
        }
    if ptype == "function_call":
        name = payload.get("name") or "tool"
        args = str(payload.get("arguments") or "")
        return {"role": "tool", "label": f"工具调用 · {name}", "text": args, "timestamp": ts, "is_raw": False}
    if ptype == "function_call_output":
        return {"role": "tool", "label": "工具返回", "text": str(payload.get("output") or ""), "timestamp": ts, "is_raw": False}
    if ptype == "session_meta":
        cwd = payload.get("cwd") or ""
        return {"role": "system", "label": "会话元数据", "text": f"工作目录：{cwd}" if cwd else stripped, "timestamp": ts, "is_raw": not cwd}
    return {"role": "raw", "label": _translate_enum(ptype) or "原文", "text": stripped, "timestamp": ts, "is_raw": True}


def valid_ref(value, optional=False):
    return (
        optional
        and value is None
        or isinstance(value, str)
        and 0 < len(value) <= 4096
        and not any(ord(char) < 32 for char in value)
    )


async def serve(context, port, channel):
    verify_peer(channel)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    connection = None
    try:
        connection = await asyncio.open_unix_connection(sock=channel, limit=16_384)
        backend = Backend(context["socket"], context["config_hash"], context["build_id"], connection)
        await backend.health()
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
            timeout_keep_alive=0,
            h11_max_incomplete_event_size=16_384,
        )
        print(f"WebUI: {app.origin}/#bootstrap={app.capability}", flush=True)
        await uvicorn.Server(config).serve(sockets=[listener])
    finally:
        listener.close()
        if connection is not None:
            connection[1].transport.abort()


def run(context, port, channel):
    asyncio.run(serve(context, port, channel))
