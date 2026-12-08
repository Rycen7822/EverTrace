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
        payload_text = json.dumps(
            {
                "host_kind": "pi",
                "session_id": "sess-pi-01",
                "cwd": "/workspace/pi-app",
                "tool_name": "mcp__evertrace__evertrace",
            },
            separators=(",", ":"),
        )
        backend = _SourceDetailBackend("pi_hook", payload_text)

        detail = asyncio.run(
            read_source_detail(backend, backend.ref, 55, backend.rev, "source_observation")
        )
        item = detail["items"][0]
        self.assertEqual(item["evidence_detail"]["source_kind"], "pi_hook")
        self.assertEqual(
            item["source_context"]["directory"],
            {"path": "/workspace/pi-app", "origin": "record"},
        )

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
        self.assertIn("来源格式：pi_hook", resp["html"])
        self.assertIn("目录：/workspace/pi-app", resp["html"])

        codex_backend = _SourceDetailBackend("codex_hook", payload_text)
        codex_detail = asyncio.run(
            read_source_detail(codex_backend, codex_backend.ref, 55, codex_backend.rev, "source_observation")
        )
        self.assertEqual(
            codex_detail["items"][0]["source_context"]["directory"],
            {"path": "/workspace/pi-app", "origin": "record"},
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
        agy_backend = _SourceDetailBackend("agy_hook", agy_payload, session_ref="sess-agy-01")
        agy_detail = asyncio.run(
            read_source_detail(agy_backend, agy_backend.ref, 55, agy_backend.rev, "source_observation")
        )
        self.assertEqual(agy_detail["items"][0]["evidence_detail"]["source_kind"], "agy_hook")
        self.assertEqual(
            agy_detail["items"][0]["source_context"]["directory"],
            {"path": "/workspace/agy-app", "origin": "record"},
        )
        agy_app = App(agy_backend, "127.0.0.1:8765")
        agy_status, agy_resp = asyncio.run(
            _post_json(
                agy_app,
                "/api/read",
                {
                    "kind": "detail",
                    "surface": "explorer",
                    "object_kind": "source_observation",
                    "reference": agy_backend.ref,
                    "revision": agy_backend.rev,
                    "frontier": "55",
                },
            )
        )
        self.assertEqual(agy_status, 200, agy_resp)
        self.assertIn("来源格式：agy_hook", agy_resp["html"])
        self.assertIn("目录：/workspace/agy-app", agy_resp["html"])

    def test_inline_directory_rejects_non_hook_mismatched_session_and_traversal(self):
        valid_payload = json.dumps(
            {"session_id": "sess-pi-01", "cwd": "/workspace/pi-app"}, separators=(",", ":")
        )
        for non_hook_kind in ("pi_session_jsonl", "agy_session_jsonl"):
            non_hook = _SourceDetailBackend(non_hook_kind, valid_payload)
            non_hook_detail = asyncio.run(
                read_source_detail(non_hook, non_hook.ref, 55, non_hook.rev, "source_observation")
            )
            self.assertIsNone(non_hook_detail["items"][0]["source_context"]["directory"])

        mismatch_payload = json.dumps(
            {"session_id": "sess-other", "cwd": "/workspace/pi-app"}, separators=(",", ":")
        )
        for hook_kind in ("pi_hook", "agy_hook"):
            mismatch = _SourceDetailBackend(hook_kind, mismatch_payload)
            mismatch_detail = asyncio.run(
                read_source_detail(mismatch, mismatch.ref, 55, mismatch.rev, "source_observation")
            )
            self.assertIsNone(mismatch_detail["items"][0]["source_context"]["directory"])

        traversal_payload = json.dumps(
            {"session_id": "sess-pi-01", "cwd": "/workspace/../etc"}, separators=(",", ":")
        )
        for hook_kind in ("pi_hook", "agy_hook"):
            traversal = _SourceDetailBackend(hook_kind, traversal_payload)
            traversal_detail = asyncio.run(
                read_source_detail(traversal, traversal.ref, 55, traversal.rev, "source_observation")
            )
            self.assertIsNone(traversal_detail["items"][0]["source_context"]["directory"])

    def test_human_jsonl_renders_agy_transcript_records_and_excludes_thinking(self):
        user_turn = _human_jsonl(
            json.dumps(
                {
                    "type": "USER_INPUT",
                    "created_at": "2026-12-08T09:00:00Z",
                    "content": "<USER_REQUEST>\nFix AGY\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nSECRET_META\n</ADDITIONAL_METADATA>",
                }
            )
        )
        self.assertEqual(user_turn["role"], "user")
        self.assertEqual(user_turn["text"], "Fix AGY")
        self.assertNotIn("SECRET_META", user_turn["text"])

        planner_turn = _human_jsonl(
            json.dumps(
                {
                    "type": "PLANNER_RESPONSE",
                    "created_at": "2026-12-08T09:00:01Z",
                    "thinking": "PRIVATE_CHAIN",
                    "content": "Done.",
                    "tool_calls": [{"name": "read_file", "args": {"Path": "a.rs"}}],
                }
            )
        )
        self.assertEqual(planner_turn["role"], "assistant")
        self.assertIn("Done.", planner_turn["text"])
        self.assertIn("[调用工具 read_file]", planner_turn["text"])
        self.assertNotIn("PRIVATE_CHAIN", planner_turn["text"])

        thinking_only = _human_jsonl(
            json.dumps({"type": "PLANNER_RESPONSE", "created_at": "2026-12-08T09:00:02Z", "thinking": "HIDDEN"})
        )
        self.assertTrue(thinking_only["is_meta"])
        self.assertNotIn("HIDDEN", thinking_only["text"])

        generic_err = _human_jsonl(
            json.dumps(
                {
                    "type": "GENERIC",
                    "created_at": "2026-12-08T09:00:03Z",
                    "content": "Created At: 2026-12-08T09:00:03Z\nCompleted At: 2026-12-08T09:00:04Z\ncmd failed",
                    "error": "exit status 1",
                }
            )
        )
        self.assertEqual(generic_err["role"], "tool")
        self.assertEqual(generic_err["label"], "工具返回 · 失败")
        self.assertEqual(generic_err["text"], "cmd failed")

        meta_only_user = _human_jsonl(
            json.dumps(
                {
                    "type": "USER_INPUT",
                    "created_at": "2026-12-08T09:00:04Z",
                    "content": "<ADDITIONAL_METADATA>\nINTERNAL_ONLY\n</ADDITIONAL_METADATA>",
                    "media": [{"mime": "image/png", "data": "AAAA"}],
                }
            )
        )
        self.assertTrue(meta_only_user["is_meta"])
        self.assertFalse(meta_only_user["is_raw"])
        self.assertNotIn("INTERNAL_ONLY", meta_only_user["text"])
        self.assertNotIn("AAAA", meta_only_user["text"])

        trunc_thinking = _human_jsonl(
            '{"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:05Z","thinking":"LONG_SECRET_CHAIN'
        )
        self.assertTrue(trunc_thinking["is_meta"])
        self.assertEqual(trunc_thinking["label"], "助手思考（已过滤）")
        self.assertNotIn("LONG_SECRET_CHAIN", trunc_thinking["text"])

        # IC3-03: Empty top-level content followed by nested tool_calls[].args.content must reach tool-call fallback.
        trunc_tool_only = _human_jsonl(
            '{"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:06Z","content":"",'
            '"tool_calls":[{"name":"write_file","args":{"content":"NESTED_FILE_BODY'
        )
        self.assertEqual(trunc_tool_only["role"], "tool")
        self.assertEqual(trunc_tool_only["label"], "工具调用")
        self.assertNotIn("NESTED_FILE_BODY", trunc_tool_only["text"])

        # IC3-04: Planner errors must render visibly before the thinking-only fallback.
        planner_err = _human_jsonl(
            json.dumps({"type": "PLANNER_RESPONSE", "created_at": "2026-12-08T09:00:07Z", "error": "RESOURCE_EXHAUSTED"})
        )
        self.assertEqual(planner_err["role"], "assistant")
        self.assertEqual(planner_err["label"], "助手 · 错误")
        self.assertEqual(planner_err["text"], "RESOURCE_EXHAUSTED")
        self.assertFalse(planner_err["is_meta"])

        trunc_planner_err = _human_jsonl(
            '{"type":"PLANNER_RESPONSE","created_at":"2026-12-08T09:00:08Z","error":"RESOURCE_EXHAUSTED","thinking":"IGNORED'
        )
        self.assertEqual(trunc_planner_err["role"], "assistant")
        self.assertEqual(trunc_planner_err["text"], "RESOURCE_EXHAUSTED")
        self.assertFalse(trunc_planner_err["is_meta"])

        # Literal <ADDITIONAL_METADATA> inside <USER_REQUEST> must stay intact while trailing host metadata is stripped.
        literal_meta = _human_jsonl(
            json.dumps(
                {
                    "type": "USER_INPUT",
                    "created_at": "2026-12-08T09:00:09Z",
                    "content": (
                        "<USER_REQUEST>\nExplain the literal <ADDITIONAL_METADATA> tag.\n</USER_REQUEST>\n"
                        "<ADDITIONAL_METADATA>\nTAIL_HOST_META"
                    ),
                }
            )
        )
        self.assertEqual(literal_meta["role"], "user")
        self.assertEqual(literal_meta["text"], "Explain the literal <ADDITIONAL_METADATA> tag.")

        # Already-sanitized search evidence_surface preserves literal metadata-like tags without re-stripping.
        sanitized_payload = json.dumps(
            {
                "type": "USER_INPUT",
                "created_at": "2026-12-08T09:00:10Z",
                "content": "Explain <ADDITIONAL_METADATA> literally.",
            }
        )
        sanitized_turn = _human_jsonl(sanitized_payload, sanitized=True)
        self.assertEqual(sanitized_turn["role"], "user")
        self.assertEqual(sanitized_turn["text"], "Explain <ADDITIONAL_METADATA> literally.")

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
        from evertrace_web.server import _human_jsonl

        turn = _human_jsonl(json.dumps({"type": "PLANNER_RESPONSE", "content": "Done", "tool_calls": True}))
        self.assertEqual(turn["role"], "assistant")
        self.assertEqual(turn["text"], "Done")


if __name__ == "__main__":
    unittest.main()
