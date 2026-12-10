"""Unit and ASGI tests for multi-host WebUI support (Codex, Pi, and AGY hooks/canaries)."""

import asyncio
import json
from pathlib import Path
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evertrace_web.backend import Backend, BackendError  # noqa: E402
from evertrace_web.server import App, _human_jsonl  # noqa: E402
from evertrace_web.sources import read_source_detail  # noqa: E402
from evertrace_web.system import read_system_overview  # noqa: E402


DATA_IDENTITY = {"database_device": 1, "database_inode": 2, "incarnation": 3}
CONFIG_HASH = "a" * 64


def _make_app_session(app):
    token = "t" * 64
    csrf = "c" * 64
    now = time.monotonic()
    app.session = {"token": token, "csrf": csrf, "started": now, "seen": now}
    return token, csrf


async def _post_json(app, path, body):
    token, csrf = _make_app_session(app)
    raw = json.dumps(body).encode("utf-8")
    sent = False
    done = asyncio.Event()
    messages = []

    async def receive():
        nonlocal sent
        if sent:
            await done.wait()
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": raw, "more_body": False}

    async def send(msg):
        messages.append(msg)
        if msg["type"] == "http.response.body" and not msg.get("more_body", False):
            done.set()

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": "POST",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": [
            (b"host", b"127.0.0.1:8765"),
            (b"origin", b"http://127.0.0.1:8765"),
            (b"content-type", b"application/json"),
            (b"content-length", str(len(raw)).encode()),
            (b"cookie", f"{app.cookie}={token}".encode()),
            (b"x-evertrace-web", b"1"),
            (b"x-evertrace-csrf", csrf.encode()),
        ],
        "client": ("127.0.0.1", 55555),
        "server": ("127.0.0.1", 8765),
    }
    await app(scope, receive, send)
    status = next(m["status"] for m in messages if m["type"] == "http.response.start")
    payload = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
    return status, json.loads(payload)


class _SourceDetailBackend:
    """Minimal backend stub for read_source_detail and detail.html rendering."""

    confirmation_available = False

    def __init__(self, source_kind, payload_text, session_ref="sess-pi-01"):
        self.ref = "obs:" + "1" * 64
        self.rev = "rev:" + "2" * 64
        self.source_kind = source_kind
        self.payload_text = payload_text
        self.payload_bytes = payload_text.encode("utf-8")
        self.session_ref = session_ref
        self.selection = {
            "object_kind": "source_observation",
            "object_ref": self.ref,
            "revision_ref": self.rev,
            "source_event_seq": 10,
        }
        self.source = {
            "observation_ref": self.rev,
            "receipt_ref": "src:" + "3" * 64,
            "source_instance_ref": f"hook:{session_ref}",
            "source_revision": "b" * 64,
            "source_record_identity": "pi-hook-delivery-v1:1",
            "payload_fingerprint": "d" * 64,
            "protected_bytes": len(self.payload_bytes),
            "original_bytes": len(self.payload_bytes),
        }

    async def read_record_window(self, reference, revision, **_kwargs):
        return {
            "kind": "record_window",
            "page": {
                "state": {
                    "frontier": 55,
                    "data_identity": DATA_IDENTITY,
                    "effective_config_hash": CONFIG_HASH,
                },
                "metadata": {
                    "row_id": reference,
                    "object_id": reference,
                    "object_kind": "source_observation",
                    "current_revision_id": revision or self.rev,
                },
                "content_state": "ready",
                "selection": self.selection,
                "info": {
                    "kind": "source",
                    "source_kind": self.source_kind,
                    "source_session_ref": self.session_ref,
                    "record": {
                        "presentation": "inline",
                        "default_retrieval_suppressed": False,
                        "event_time_us": 1_700_000_000_000_000,
                        "recorded_at_us": 1_700_000_000_000_000,
                        "event_time_provenance": "observed",
                        "observation_role": "tool_call",
                        "source_role": "host",
                        "content_trust": "observed",
                        "completeness": "complete",
                        "archive_mode": "inline",
                    },
                    "source": self.source,
                },
            },
        }

    async def read_source_window(self, _ref, _rev, byte_range, _identity, _source, field="presentation"):
        offset = byte_range["offset"]
        chunk = self.payload_bytes[offset : offset + byte_range["length"]]
        return {
            "kind": "source_window",
            "page": {
                "field": field,
                "content_state": "ready",
                "state": {
                    "frontier": 55,
                    "data_identity": DATA_IDENTITY,
                    "effective_config_hash": CONFIG_HASH,
                },
                "source": self.source,
                "selection": self.selection,
                "default_retrieval_suppressed": False,
                "window": {
                    "start": offset,
                    "end": offset + len(chunk),
                    "total_bytes": len(self.payload_bytes),
                    "text": chunk.decode("utf-8"),
                },
            },
        }

    async def read_batch(self, _items, expected_frontier=None, expected_data_identity=None):
        return {
            "kind": "metadata_batch",
            "page": {
                "state": {
                    "frontier": 55,
                    "data_identity": expected_data_identity or DATA_IDENTITY,
                    "effective_config_hash": CONFIG_HASH,
                },
                "items": [{"kind": "sources", "page": {"records": []}}],
            },
        }


class _SystemBackend:
    """Minimal backend stub for system overview rendering and /api/host-check."""

    def __init__(self):
        self.canary_calls = []

    async def diagnostics(self):
        return {
            "frontier": 88,
            "diagnostics": {
                "config_version": 1,
                "algorithm_revision": 1,
                "config_hash": CONFIG_HASH,
                "tables": [{"version": 1, "checkpoint": 88}] * 4,
                "checks": [
                    {"name": "host_wiring", "state": "checked", "count": 2, "limit": 2},
                    {"name": "jobs_failed_history", "state": "historical", "count": 0, "limit": None},
                    {"name": "llm_daily_calls", "state": "disabled", "count": None, "limit": 100},
                ],
                "host": {
                    "status": "observed",
                    "native_delivery_observed": True,
                    "mcp_claim_consumed": True,
                    "capture_receipt_observed": True,
                },
            },
            "registered_hosts": [
                {"host_id": "codex_installed", "label": "Codex (受管接入)", "wiring_verified": True},
                {"host_id": "pi_installed", "label": "Pi (受管接入)", "wiring_verified": True},
                {"host_id": "agy_installed", "label": "Antigravity (受管接入)", "wiring_verified": True},
            ],
        }

    async def repository_access_overview(self, limit=64):
        return {"frontier": 88, "items": [], "next_cursor": None}

    async def config_read(self):
        return None

    async def run_registered_host_canary(self, host_id):
        self.canary_calls.append(host_id)
        return {
            "status": "observed",
            "native_delivery_observed": True,
            "mcp_claim_consumed": True,
            "capture_receipt_observed": True,
        }


class MultiHostUiTests(unittest.TestCase):
    def test_pi_hook_source_detail_extracts_inline_directory_and_renders_html(self):
        pi_payload = json.dumps(
            {
                "host_kind": "pi",
                "session_id": "sess-pi-01",
                "cwd": "/workspace/pi-app",
                "tool_name": "mcp__evertrace__evertrace",
            },
            separators=(",", ":"),
        )
        agy_payload = json.dumps(
            {
                "host_kind": "agy",
                "session_id": "sess-agy-01",
                "cwd": "/workspace/agy-app",
                "tool_name": "call_mcp_tool",
            },
            separators=(",", ":"),
        )
        cases = [
            ("pi_hook", pi_payload, "sess-pi-01", "/workspace/pi-app", True),
            ("codex_hook", pi_payload, "sess-pi-01", "/workspace/pi-app", False),
            ("agy_hook", agy_payload, "sess-agy-01", "/workspace/agy-app", True),
        ]
        for source_kind, payload_text, session_ref, expected_dir, check_html in cases:
            with self.subTest(source_kind=source_kind):
                backend = _SourceDetailBackend(source_kind, payload_text, session_ref=session_ref)
                detail = asyncio.run(
                    read_source_detail(backend, backend.ref, 55, backend.rev, "source_observation")
                )
                item = detail["items"][0]
                self.assertEqual(item["evidence_detail"]["source_kind"], source_kind)
                self.assertEqual(
                    item["source_context"]["directory"],
                    {"path": expected_dir, "origin": "record"},
                )
                if check_html:
                    app = App(backend, "127.0.0.1:8765")
                    status, resp = asyncio.run(
                        _post_json(
                            app,
                            "/api/read",
                            {
                                "kind": "detail",
                                "surface": "explorer",
                                "object_kind": "source_observation",
                                "reference": backend.ref,
                                "revision": backend.rev,
                                "frontier": "55",
                            },
                        )
                    )
                    self.assertEqual(status, 200, resp)
                    self.assertEqual(resp["source_preview"], payload_text)
                    self.assertIn(f"来源格式：{source_kind}", resp["html"])
                    self.assertIn(f"目录：{expected_dir}", resp["html"])

    def test_inline_directory_rejects_non_hook_mismatched_session_and_traversal(self):
        cases = [
            ("pi_session_jsonl", {"session_id": "sess-pi-01", "cwd": "/workspace/pi-app"}),
            ("agy_session_jsonl", {"session_id": "sess-pi-01", "cwd": "/workspace/pi-app"}),
            ("pi_hook", {"session_id": "sess-other", "cwd": "/workspace/pi-app"}),
            ("agy_hook", {"session_id": "sess-other", "cwd": "/workspace/pi-app"}),
            ("pi_hook", {"session_id": "sess-pi-01", "cwd": "/workspace/../etc"}),
            ("agy_hook", {"session_id": "sess-pi-01", "cwd": "/workspace/../etc"}),
        ]
        for kind, payload_obj in cases:
            with self.subTest(kind=kind, payload=payload_obj):
                backend = _SourceDetailBackend(kind, json.dumps(payload_obj, separators=(",", ":")))
                detail = asyncio.run(
                    read_source_detail(backend, backend.ref, 55, backend.rev, "source_observation")
                )
                self.assertIsNone(detail["items"][0]["source_context"]["directory"])

    def test_human_jsonl_renders_agy_transcript_records_and_excludes_thinking(self):
        cases = [
            (
                "user_request_strips_metadata",
                json.dumps(
                    {
                        "type": "USER_INPUT",
                        "created_at": "2026-12-08T09:00:00Z",
                        "content": "<USER_REQUEST>\nFix AGY\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nSECRET_META\n</ADDITIONAL_METADATA>",
                    }
                ),
                False,
                {"role": "user", "text": "Fix AGY"},
                [],
                ["SECRET_META"],
            ),
            (
                "planner_with_tool_calls_hides_thinking",
                json.dumps(
                    {
                        "type": "PLANNER_RESPONSE",
                        "created_at": "2026-12-08T09:00:01Z",
                        "thinking": "PRIVATE_CHAIN",
                        "content": "Done.",
                        "tool_calls": [{"name": "read_file", "args": {"Path": "a.rs"}}],
                    }
                ),
                False,
                {"role": "assistant"},
                ["Done.", "[调用工具 read_file]"],
                ["PRIVATE_CHAIN"],
            ),
            (
                "thinking_only_is_meta",
                json.dumps({"type": "PLANNER_RESPONSE", "created_at": "2026-12-08T09:00:02Z", "thinking": "HIDDEN"}),
                False,
                {"is_meta": True},
                [],
                ["HIDDEN"],
            ),
            (
                "generic_tool_error",
                json.dumps(
                    {
                        "type": "GENERIC",
                        "created_at": "2026-12-08T09:00:03Z",
                        "content": "Created At: 2026-12-08T09:00:03Z\nCompleted At: 2026-12-08T09:00:04Z\ncmd failed",
                        "error": "exit status 1",
                    }
                ),
                False,
                {"role": "tool", "label": "工具返回 · 失败", "text": "cmd failed"},
                [],
                [],
            ),
            (
                "meta_only_user_hides_media_and_metadata",
                json.dumps(
                    {
                        "type": "USER_INPUT",
                        "created_at": "2026-12-08T09:00:04Z",
                        "content": "<ADDITIONAL_METADATA>\nINTERNAL_ONLY\n</ADDITIONAL_METADATA>",
                        "media": [{"mime": "image/png", "data": "AAAA"}],
                    }
                ),
                False,
                {"is_meta": True, "is_raw": False},
                [],
                ["INTERNAL_ONLY", "AAAA"],
            ),
            (
                "truncated_thinking_is_filtered",
                '{"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:05Z","thinking":"LONG_SECRET_CHAIN',
                False,
                {"is_meta": True, "label": "助手思考（已过滤）"},
                [],
                ["LONG_SECRET_CHAIN"],
            ),
            (
                "truncated_tool_only_does_not_leak_nested_content",
                '{"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:06Z","content":"",'
                '"tool_calls":[{"name":"write_file","args":{"content":"NESTED_FILE_BODY',
                False,
                {"role": "tool", "label": "工具调用"},
                [],
                ["NESTED_FILE_BODY"],
            ),
            (
                "planner_error_renders_visibly",
                json.dumps({"type": "PLANNER_RESPONSE", "created_at": "2026-12-08T09:00:07Z", "error": "RESOURCE_EXHAUSTED"}),
                False,
                {"role": "assistant", "label": "助手 · 错误", "text": "RESOURCE_EXHAUSTED", "is_meta": False},
                [],
                [],
            ),
            (
                "truncated_planner_error_renders_visibly",
                '{"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:08Z","error":"RESOURCE_EXHAUSTED","thinking":"IGNORED',
                False,
                {"role": "assistant", "text": "RESOURCE_EXHAUSTED", "is_meta": False},
                [],
                [],
            ),
            (
                "literal_metadata_inside_user_request",
                json.dumps(
                    {
                        "type": "USER_INPUT",
                        "created_at": "2026-12-08T09:00:09Z",
                        "content": (
                            "<USER_REQUEST>\nExplain the literal <ADDITIONAL_METADATA> tag.\n</USER_REQUEST>\n"
                            "<ADDITIONAL_METADATA>\nTAIL_HOST_META"
                        ),
                    }
                ),
                False,
                {"role": "user", "text": "Explain the literal <ADDITIONAL_METADATA> tag."},
                [],
                [],
            ),
            (
                "already_sanitized_preserves_literal_tag",
                json.dumps(
                    {
                        "type": "USER_INPUT",
                        "created_at": "2026-12-08T09:00:10Z",
                        "content": "Explain <ADDITIONAL_METADATA> literally.",
                    }
                ),
                True,
                {"role": "user", "text": "Explain <ADDITIONAL_METADATA> literally."},
                [],
                [],
            ),
        ]
        for name, raw, sanitized, expected, must_contain, must_exclude in cases:
            with self.subTest(case=name):
                turn = _human_jsonl(raw, sanitized=sanitized)
                for key, value in expected.items():
                    self.assertEqual(turn[key], value)
                for needle in must_contain:
                    self.assertIn(needle, turn["text"])
                for forbidden in must_exclude:
                    self.assertNotIn(forbidden, turn["text"])

        sanitized_payload = cases[-1][1]
        app = App(None, "127.0.0.1:8765")
        rendered = app.templates.get_template("search_results.html").render(
            messages=[],
            hits=[{"candidate_id": "c1", "object_kind": "evidence_surface", "row_variant": "evidence_surface", "source_ref": "src:1"}],
            candidates={"c1": {"text": sanitized_payload}},
            citations={},
            types={},
            status="complete",
            view=None,
            order={},
            projection=1,
            authority=1,
        )
        self.assertIn("Explain &lt;ADDITIONAL_METADATA&gt; literally.", rendered)

    def test_backend_run_registered_host_canary_allows_codex_pi_and_agy_only(self):
        captured = []

        class StubBackend(Backend):
            def __init__(self):
                self.config_hash = CONFIG_HASH

            async def _request(self, read, *, write=False, raw_command=None, timeout=5.0, **_kwargs):
                captured.append({"read": read, "write": write, "raw_command": raw_command, "timeout": timeout})
                return {"host_canary": {"status": "observed"}}

        backend = StubBackend()
        for host_id in ("codex_installed", "pi_installed", "agy_installed"):
            result = asyncio.run(backend.run_registered_host_canary(host_id))
            self.assertEqual(result, {"status": "observed"})

        self.assertEqual(
            [entry["raw_command"] for entry in captured],
            [
                {"run_registered_host_canary": {"host_id": "codex_installed"}},
                {"run_registered_host_canary": {"host_id": "pi_installed"}},
                {"run_registered_host_canary": {"host_id": "agy_installed"}},
            ],
        )

        for bad_host in ("unknown_host", "", None, 123, ["agy_installed"], {"host_id": "agy_installed"}):
            with self.assertRaises(BackendError) as ctx:
                asyncio.run(backend.run_registered_host_canary(bad_host))
            self.assertEqual(ctx.exception.code, "invalid_input")

    def test_system_overview_and_host_check_endpoint_support_pi_and_agy_installed(self):
        backend = _SystemBackend()
        app = App(backend, "127.0.0.1:8765")

        overview = asyncio.run(read_system_overview(backend, app.templates))
        self.assertIn('data-run-host-check="codex_installed"', overview["html"])
        self.assertIn('data-run-host-check="pi_installed"', overview["html"])
        self.assertIn('data-run-host-check="agy_installed"', overview["html"])
        self.assertIn("Pi (自动集成)", overview["html"])
        self.assertIn("Antigravity (自动集成)", overview["html"])
        self.assertNotIn("（余 None）", overview["html"])
        self.assertNotIn("历史失败 0 次", overview["html"])

        status, resp = asyncio.run(_post_json(app, "/api/host-check", {"host_id": "pi_installed"}))
        self.assertEqual(status, 200, resp)
        self.assertEqual(resp["host_id"], "pi_installed")
        self.assertEqual(resp["status_label"], "通信链路正常")
        self.assertFalse(resp["paid_provider_authorized"])
        self.assertEqual(resp["diagnostic"]["status"], "observed")
        self.assertTrue(resp["diagnostic"]["capture_receipt_observed"])

        status_agy, resp_agy = asyncio.run(_post_json(app, "/api/host-check", {"host_id": "agy_installed"}))
        self.assertEqual(status_agy, 200, resp_agy)
        self.assertEqual(resp_agy["host_id"], "agy_installed")
        self.assertEqual(resp_agy["status_label"], "通信链路正常")

        class _SimulatedAgyBackend(_SystemBackend):
            async def diagnostics(self):
                reply = await super().diagnostics()
                reply["diagnostics"]["host"]["simulated_local_smoke"] = True
                return reply

        sim_app = App(_SimulatedAgyBackend(), "127.0.0.1:8765")
        sim_overview = asyncio.run(read_system_overview(sim_app.backend, sim_app.templates))
        self.assertIn("最近模拟冒烟（非实际宿主投递）", sim_overview["html"])
        self.assertIn("需在新 Antigravity 会话中验证", sim_overview["html"])

        status_codex, resp_codex = asyncio.run(
            _post_json(app, "/api/host-check", {"host_id": "codex_installed"})
        )
        self.assertEqual(status_codex, 200, resp_codex)
        self.assertEqual(resp_codex["host_id"], "codex_installed")
        self.assertEqual(backend.canary_calls, ["pi_installed", "agy_installed", "codex_installed"])

        for bad_payload in (
            {"host_id": "other_host"},
            {"host_id": ["pi_installed"]},
            {"host_id": "pi_installed", "extra": True},
            {},
        ):
            bad_status, bad_resp = asyncio.run(_post_json(app, "/api/host-check", bad_payload))
            self.assertEqual(bad_status, 400, bad_resp)
            self.assertEqual(bad_resp, {"error": "invalid_input"})

    def test_system_overview_splits_normalization_and_browse_only_paused_state(self):
        class _PausedBackend(_SystemBackend):
            async def diagnostics(self):
                reply = await super().diagnostics()
                reply["diagnostics"]["checks"] = [
                    {"name": "background_scheduler", "state": "disabled", "count": None, "limit": None},
                    {"name": "jobs_queued", "state": "checked", "count": 15291, "limit": None},
                    {"name": "jobs_queued_primary", "state": "checked", "count": 108, "limit": None},
                    {"name": "jobs_queued_normalization", "state": "checked", "count": 15183, "limit": None},
                    {"name": "jobs_leased", "state": "checked", "count": 0, "limit": None},
                ]
                return reply

        paused = _PausedBackend()
        app = App(paused, "127.0.0.1:8765")
        overview = asyncio.run(read_system_overview(paused, app.templates))
        self.assertIn("运行中（仅浏览）", overview["html"])
        self.assertIn("调度已暂停", overview["html"])
        self.assertIn("待处理 108 项", overview["html"])
        self.assertIn("格式整理 15,183 条", overview["html"])
        self.assertIn('data-active-jobs="0"', overview["html"])
        self.assertIn('data-scheduler-paused="1"', overview["html"])

    def test_jobs_list_and_detail_share_labels_and_expired_lease_status(self):
        app = App(_SystemBackend(), "127.0.0.1:8765")
        jobs = [
            {
                "job_id": "019d0000-0000-7000-8000-0000000000f1",
                "kind": "mechanical_forgetting_v1",
                "state": "leased",
                "target_revision": "repo:019d0000-0000-7000-8000-0000000000aa",
                "attempt": 1,
                "terminal": None,
                "model_id": None,
                "backoff_until_us": None,
                "target_watermark": 10,
                "target_generation": 1,
                "lease_until_us": 1_000,
                "algorithm_revision": 1,
            },
            {
                "job_id": "019d0000-0000-7000-8000-0000000000f2",
                "kind": "physical_normalization",
                "state": "failed",
                "target_revision": "obs:019d0000-0000-7000-8000-0000000000bb",
                "attempt": 2,
                "terminal": {"reason": "revoked", "result_ref": None},
                "model_id": None,
                "backoff_until_us": None,
                "target_watermark": 11,
                "target_generation": 1,
                "lease_until_us": None,
                "algorithm_revision": 1,
            },
        ]
        jobs_html = app.templates.get_template("jobs.html").render(jobs=jobs, now_us=2_000)
        self.assertIn("记忆自动休眠巡检", jobs_html)
        self.assertIn("消息格式整理", jobs_html)
        self.assertIn("租约已过期", jobs_html)
        detail_html = app.templates.get_template("job_detail.html").render(job=jobs[0], result=None, now_us=2_000)
        self.assertIn("<h2>记忆自动休眠巡检</h2>", detail_html)
        self.assertIn("租约已过期（等待后台调度恢复）", detail_html)
        revoked_detail = app.templates.get_template("job_detail.html").render(job=jobs[1], result=None, now_us=2_000)
        self.assertIn("已撤销", revoked_detail)

    def test_agy_planner_response_ignores_non_array_tool_calls(self):
        turn = _human_jsonl(json.dumps({"type": "PLANNER_RESPONSE", "content": "Done", "tool_calls": True}))
        self.assertEqual(turn["role"], "assistant")
        self.assertEqual(turn["text"], "Done")

    def test_source_catalog_titles_and_include_subagents_filter(self):
        from evertrace_web.backend import BackendError, normalize_source_query
        from evertrace_web.sources import _source_entry

        self.assertEqual(normalize_source_query(None)["include_subagents"], False)
        self.assertEqual(normalize_source_query({"include_subagents": True})["include_subagents"], True)
        self.assertEqual(normalize_source_query(None)["imported_only"], False)
        self.assertEqual(normalize_source_query({"imported_only": True})["imported_only"], True)
        with self.assertRaises(BackendError):
            normalize_source_query({"include_subagents": "yes"})
        with self.assertRaises(BackendError):
            normalize_source_query({"imported_only": "yes"})

        base_record = {
            "key": "session-agy:001dbc6c",
            "session_id": "001dbc6c-cf8f-44ea-aaa2-19f6601006b7",
            "source_instance_id": "session-agy:001dbc6c-cf8f-44ea-aaa2-19f6601006b7",
            "catalog_revision": 1,
            "source_revision": "a" * 64,
            "metadata_state": "indexed",
            "body_state": "not_imported",
            "access_decision": None,
            "workspace_resolution_kind": "repository",
            "resolved_repository_id": None,
            "resolved_worktree_id": None,
            "prospective_repository_id": None,
            "prospective_worktree_id": None,
            "selection_basis": "catalogue",
            "repository_read_restrictions": None,
            "workspace_hint": "/home/xu/project/harness/EverTrace",
            "title": "EverTrace开发 · browser",
            "is_subagent": True,
            "source_format": "agy_transcript_jsonl_v1",
            "started_at_us": 1_796_700_000_000_000,
            "ended_at_us": None,
            "file_size": 120_000,
            "file_mtime_us": 1_796_786_400_000_000,
            "observed_end": None,
            "record_start": None,
            "origin_closed": None,
            "archived_through": None,
            "earlier_through": None,
            "job_id": None,
            "job_state": None,
        }
        entry = _source_entry(base_record)
        app = App(None, "127.0.0.1:8765")
        list_html = app.templates.get_template("source_catalog.html").render(
            groups=[{"session_id": entry["session_id"], "entries": [entry]}],
            state="ready",
        )
        self.assertIn("EverTrace开发 · browser", list_html)
        self.assertIn(f'更新于 {entry["updated_short"]}', list_html)
        self.assertNotEqual(entry["updated_short"], entry["started_short"])
        self.assertIn("AGY · 子会话 · EverTrace", list_html)
        detail_html = app.templates.get_template("source_catalog_detail.html").render(
            item=entry, timeline=None, page_limit=12
        )
        self.assertIn("<h2>EverTrace开发 · browser", detail_html)
        self.assertIn("AGY · 子会话", detail_html)
        self.assertIn(f'{entry["started_short"]} – {entry["updated_short"]}', detail_html)

        fallback_entry = _source_entry(
            {**base_record, "title": None, "is_subagent": False, "file_mtime_us": None}
        )
        self.assertEqual(fallback_entry["updated_short"], fallback_entry["started_short"])
        fallback_html = app.templates.get_template("source_catalog.html").render(
            groups=[{"session_id": fallback_entry["session_id"], "entries": [fallback_entry]}],
            state="ready",
        )
        self.assertIn(">EverTrace</span>", fallback_html)
        self.assertIn(f'更新于 {fallback_entry["started_short"]}', fallback_html)
        self.assertNotIn("子会话", fallback_html)

    def test_uuid7_timestamps_render_on_job_memory_and_review_cards(self):
        from evertrace_web.server import _format_uuid7_time

        job_id = "01a260e9-718c-78b2-a289-8176b2f66d82"
        expected_min = _format_uuid7_time(job_id)
        expected_sec = _format_uuid7_time(f"atom:{job_id}", seconds=True)
        self.assertIsNotNone(expected_min)
        self.assertTrue(expected_sec.startswith(expected_min))
        self.assertIsNone(_format_uuid7_time("not-a-uuid7"))

        app = App(None, "127.0.0.1:8765")
        jobs_html = app.templates.get_template("jobs.html").render(
            jobs=[{
                "job_id": job_id,
                "kind": "semantic_synthesis_v1",
                "state": "succeeded",
                "target_revision": "ep:1",
                "attempt": 1,
                "terminal": {"reason": "completed"},
            }],
            now_us=0,
        )
        self.assertIn(expected_min, jobs_html)

        detail_html = app.templates.get_template("job_detail.html").render(
            job={
                "job_id": job_id,
                "kind": "semantic_synthesis_v1",
                "state": "succeeded",
                "target_revision": "ep:1",
                "target_watermark": 1,
                "target_generation": 1,
                "attempt": 1,
                "model_id": "deepseek-v4.1-flash",
                "algorithm_revision": "1",
                "backoff_until_us": None,
                "lease_until_us": None,
                "terminal": {"reason": "completed", "result_ref": None},
            },
            result=None,
            now_us=0,
        )
        self.assertIn("创建时间", detail_html)
        self.assertIn(expected_sec, detail_html)

        mem_html = app.templates.get_template("list.html").render(
            items=[{
                "stable_key": f"object:semantic:atom:{job_id}",
                "revision_ref": job_id,
                "object_ref": f"atom:{job_id}",
                "object_kind": "atom_revision",
                "proposal": None,
                "publication_state": None,
                "epistemic": "derived",
                "authority": "none",
                "scope_ref": "repo:01a25c56",
                "source_event_seq": 42,
                "reading_preview": {"state": "ready", "title": "规则标题", "excerpt": "规则摘要", "origin": "stored_value"},
            }],
            empty_message="空",
        )
        self.assertIn(expected_min, mem_html)
        self.assertIn("repo:01a25c56", mem_html)

        obs_html = app.templates.get_template("observations.html").render(
            items=[{
                "row_id": f"object:semantic:revision_proposal:{job_id}",
                "current_revision_id": job_id,
                "object_id": f"proposal:{job_id}",
                "object_kind": "revision_proposal_revision",
                "lifecycle": "pending",
                "pending_proposal": {"target_kind": "atom", "operation": "create", "status": "pending", "eligibility": "manual_required"},
                "reading_preview": {"state": "ready", "title": "提案标题", "excerpt": "提案摘要", "badge": "fact"},
            }],
            surface="inbox",
            automatic=False,
            continued=False,
        )
        self.assertIn(expected_min, obs_html)


if __name__ == "__main__":
    unittest.main()
