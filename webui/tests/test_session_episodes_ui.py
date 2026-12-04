"""Unit and template tests for the Sources session Episode progress timeline."""

import asyncio
import json
from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evertrace_web.backend import Backend, BackendError  # noqa: E402
from evertrace_web.server import App  # noqa: E402
from evertrace_web.sources import read_session_episodes  # noqa: E402


DATA_IDENTITY = {"database_device": 1, "database_inode": 2, "incarnation": 3}
CONFIG_HASH = "a" * 64


class FakeBackend:
    """In-memory stub for Backend.read_batch used by WebUI read model tests."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    async def read_batch(self, items, frontier=None, identity=None):
        self.calls.append({"items": items, "frontier": frontier, "identity": identity})
        return self.handler(items, frontier, identity)


def _sample_episode(ep_id, rev_id, wm, obs_ref, label="tune lr", goal="lower lr"):
    return {
        "episode_id": ep_id,
        "episode_revision_id": rev_id,
        "phase_kind": "implement",
        "phase_label": label,
        "local_goal": goal,
        "lifecycle_status": "closed",
        "boundary_status": "confirmed",
        "source_watermark": wm,
        "observation_count": 3,
        "digests": [
            {
                "semantic_digest_id": f"sdig:00000000-0000-7000-8000-0000000000{wm:02d}",
                "status": "llm_enriched",
                "completeness": "complete",
                "trigger": "episode_finalization",
                "created_at_us": 1_700_000_000_000_000,
                "from_watermark": wm - 1,
                "to_watermark": wm,
                "decision_delta": [
                    {"label": "lr choice", "value": "use 3e-4", "direct_refs": [obs_ref]}
                ],
                "failed_routes": [
                    {"label": "oom route", "value": "lr=1e-2 caused OOM", "direct_refs": [obs_ref]}
                ],
                "outcome_delta": [
                    {"label": "eval", "value": "val_bpb=1.184", "direct_refs": [obs_ref]}
                ],
                "open_loops": [
                    {"label": "resume", "value": "check ckpt resume", "direct_refs": [obs_ref]}
                ],
                "resolved_items": [
                    {"label": "oom fixed", "value": "no OOM on batch 64", "direct_refs": [obs_ref]}
                ],
                "progress_delta": [
                    {"label": "step", "value": "completed warmup run", "direct_refs": [obs_ref]}
                ],
                "omissions": [],
                "selected_direct_refs": [obs_ref],
            }
        ],
    }


def _sample_catalog_item(session_id="sess-01", source_id="session-rollout:sess-01:abc"):
    return {
        "session_id": session_id,
        "source_instance_id": source_id,
        "source_revision": "b" * 64,
        "catalog_revision": 1,
        "body_state": "imported",
        "body_label": "已记录导入完成",
        "workspace_resolution_kind": "repository",
        "selection_basis": "catalogue",
        "selection_label": "已登记目录",
        "selection_note": None,
        "prospective_repository_id": None,
        "prospective_worktree_id": None,
        "resolved_repository_id": "repo:01",
        "resolved_worktree_id": "wt:01",
        "workspace_hint": "/tmp/repo",
        "progress_label": "已确认前缀水位 100",
        "job_id": None,
        "job_state": None,
        "source_format": "codex_session_jsonl",
        "started_label": "2026-09-09 00:00:00",
        "ended_label": "2026-09-09 00:10:00",
        "file_size": 2048,
    }


class SessionEpisodesUiTests(unittest.TestCase):
    def test_backend_read_batch_validates_session_episodes_item(self):
        captured = []

        class StubBackend(Backend):
            def __init__(self):
                self.config_hash = CONFIG_HASH

            async def _request(self, payload):
                captured.append(payload)
                return {
                    "kind": "metadata_batch",
                    "page": {
                        "state": {
                            "frontier": 12,
                            "data_identity": DATA_IDENTITY,
                            "effective_config_hash": CONFIG_HASH,
                        },
                        "items": [],
                    },
                }

        backend = StubBackend()
        asyncio.run(
            backend.read_batch(
                [
                    {
                        "kind": "session_episodes",
                        "session_id": "sess-1",
                        "source_instance_id": "session-rollout:sess-1:x",
                        "after": "ep:10:ep:019d0000-0000-7000-8000-000000000001",
                        "limit": 16,
                    }
                ],
                12,
                DATA_IDENTITY,
            )
        )
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0]["query"]["items"][0]["kind"], "session_episodes")

        invalid_cases = [
            ([{"kind": "session_episodes", "session_id": "", "limit": 8}], None, None),
            ([{"kind": "session_episodes", "session_id": "s", "limit": 0}], None, None),
            ([{"kind": "session_episodes", "session_id": "s", "limit": 33}], None, None),
            ([{"kind": "session_episodes", "session_id": "s", "after": "ep:1:ep:x", "limit": 8}], None, None),
            ([{"kind": "session_episodes", "session_id": "s", "extra": 1, "limit": 8}], None, None),
        ]
        for items, frontier, identity in invalid_cases:
            with self.assertRaises(BackendError):
                asyncio.run(backend.read_batch(items, frontier, identity))

    def test_read_session_episodes_cursor_pagination_and_conflict(self):
        next_native = "ep:10:ep:019d0000-0000-7000-8000-000000000010"

        def handler(items, frontier, identity):
            item = items[0]
            if item["after"] is None:
                return {
                    "kind": "metadata_batch",
                    "page": {
                        "state": {
                            "frontier": 42,
                            "data_identity": DATA_IDENTITY,
                            "effective_config_hash": CONFIG_HASH,
                        },
                        "items": [
                            {
                                "kind": "session_episodes",
                                "page": {
                                    "session_id": item["session_id"],
                                    "source_instance_id": item["source_instance_id"],
                                    "state": "ready",
                                    "episodes": [
                                        _sample_episode(
                                            "ep:019d0000-0000-7000-8000-000000000010",
                                            "rev:019d0000-0000-7000-8000-000000000010",
                                            10,
                                            "obs:" + "1" * 64,
                                        )
                                    ],
                                    "legacy_digests": [],
                                    "pending_uncut_count": 2,
                                    "matching_count": 2,
                                    "next": next_native,
                                },
                            }
                        ],
                    },
                }
            return {
                "kind": "metadata_batch",
                "page": {
                    "state": {
                        "frontier": 42,
                        "data_identity": DATA_IDENTITY,
                        "effective_config_hash": CONFIG_HASH,
                    },
                    "items": [
                        {
                            "kind": "session_episodes",
                            "page": {
                                "session_id": item["session_id"],
                                "source_instance_id": item["source_instance_id"],
                                "state": "ready",
                                "episodes": [
                                    _sample_episode(
                                        "ep:019d0000-0000-7000-8000-000000000020",
                                        "rev:019d0000-0000-7000-8000-000000000020",
                                        20,
                                        "obs:" + "2" * 64,
                                    )
                                ],
                                "legacy_digests": [],
                                "pending_uncut_count": 2,
                                "matching_count": 2,
                                "next": None,
                            },
                        }
                    ],
                },
            }

        backend = FakeBackend(handler)
        first = asyncio.run(
            read_session_episodes(backend, "sess-1", "session-rollout:sess-1:a", limit=1)
        )
        self.assertEqual(first["kind"], "session_episodes")
        cursor = first["page"]["next_cursor"]
        self.assertIsNotNone(cursor)
        parsed = json.loads(cursor)
        self.assertEqual(parsed["algorithm"], "session_episodes_v1")
        self.assertEqual(parsed["position"], next_native)

        second = asyncio.run(
            read_session_episodes(
                backend, "sess-1", "session-rollout:sess-1:a", after=cursor, frontier=42, limit=1
            )
        )
        self.assertIsNone(second["page"]["next_cursor"])
        self.assertEqual(len(second["page"]["episodes"]), 1)

        with self.assertRaises(BackendError):
            asyncio.run(
                read_session_episodes(
                    backend, "sess-other", "session-rollout:sess-1:a", after=cursor, frontier=42
                )
            )
        with self.assertRaises(BackendError):
            asyncio.run(
                read_session_episodes(
                    backend, "sess-1", "session-rollout:sess-1:a", after=cursor, frontier=99
                )
            )

        conflict_backend = FakeBackend(lambda *_args: {"kind": "conflict"})
        self.assertEqual(
            asyncio.run(read_session_episodes(conflict_backend, "sess-1")),
            {"kind": "conflict"},
        )

    def test_template_orders_digest_fields_escapes_xss_and_renders_citations(self):
        app = App(FakeBackend(lambda *_args: {"kind": "conflict"}), "127.0.0.1:8765")
        obs_ref = "obs:" + "a" * 64
        ep = _sample_episode(
            "ep:019d0000-0000-7000-8000-000000000010",
            "rev:019d0000-0000-7000-8000-000000000010",
            10,
            obs_ref,
            label="<script>alert(1)</script>",
            goal="Goal <b>escaped</b>",
        )
        ep["digests"][0]["decision_delta"][0]["value"] = "<img src=x onerror=alert(1)>"
        timeline = {
            "session_id": "sess-01",
            "source_instance_id": "session-rollout:sess-01:abc",
            "state": "ready",
            "episodes": [ep],
            "legacy_digests": [],
            "pending_uncut_count": 3,
            "matching_count": 2,
            "frontier": 42,
            "next_cursor": '{"algorithm":"session_episodes_v1"}',
        }
        html = app.templates.get_template("source_catalog_detail.html").render(
            item=_sample_catalog_item(), timeline=timeline
        )

        # Field priority ordering: decision -> failed_routes -> outcome -> open_loops -> resolved -> progress.
        positions = [
            html.index('data-delta-field="decision_delta"'),
            html.index('data-delta-field="failed_routes"'),
            html.index('data-delta-field="outcome_delta"'),
            html.index('data-delta-field="open_loops"'),
            html.index('data-delta-field="resolved_items"'),
            html.index('data-delta-field="progress_delta"'),
        ]
        self.assertEqual(positions, sorted(positions))

        # Clickable ref_pill citations & pending badge & load-more button.
        self.assertIn(f'data-link-key="{obs_ref}"', html)
        self.assertIn('data-kind="source_observation"', html)
        self.assertIn("待切分观察 3 条", html)
        self.assertIn("data-session-episodes-next", html)

        # Strict XSS escaping & CSP (no raw <script> or inline event handler attributes on HTML tags).
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<img src=x onerror=alert(1)>", html)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", html)
        self.assertIsNone(re.search(r"<[^>]*\son[a-z]+\s*=", html, re.IGNORECASE))

    def test_template_legacy_fallback_and_access_denied_fail_closed(self):
        app = App(FakeBackend(lambda *_args: {"kind": "conflict"}), "127.0.0.1:8765")
        obs_ref = "src:" + "b" * 64
        legacy_digest = _sample_episode("ep:1", "rev:1", 10, obs_ref)["digests"][0]
        legacy_html = app.templates.get_template("source_catalog_detail.html").render(
            item=_sample_catalog_item(),
            timeline={
                "session_id": "sess-01",
                "source_instance_id": "session-rollout:sess-01:abc",
                "state": "ready",
                "episodes": [],
                "legacy_digests": [legacy_digest],
                "pending_uncut_count": 0,
                "matching_count": 1,
                "frontier": 42,
                "next_cursor": None,
            },
        )
        self.assertIn("以下展示已保留的历史会话摘要", legacy_html)
        self.assertIn("episode-digest-legacy", legacy_html)
        self.assertIn('data-kind="source_receipt"', legacy_html)

        denied_html = app.templates.get_template("source_catalog_detail.html").render(
            item=_sample_catalog_item(),
            timeline={
                "session_id": "sess-01",
                "source_instance_id": "session-rollout:sess-01:abc",
                "state": "access_denied",
                "episodes": [],
                "legacy_digests": [],
                "pending_uncut_count": 0,
                "matching_count": None,
                "frontier": 42,
                "next_cursor": None,
            },
        )
        self.assertIn("无读取许可或仓库信任受限", denied_html)
        self.assertNotIn("episode-card", denied_html)
        self.assertNotIn("episode-digest", denied_html)
        self.assertNotIn("citation-pill", denied_html)
        self.assertNotIn("data-session-episodes-next", denied_html)

    def test_sidebar_keeps_exact_five_views(self):
        index_html = (
            Path(__file__).resolve().parents[1] / "src/evertrace_web/templates/index.html"
        ).read_text(encoding="utf-8")
        routes = re.findall(r'data-route="([^"]+)"', index_html)
        self.assertEqual(routes, ["overview", "memories", "sources", "review", "system"])

    def test_api_read_source_catalog_and_session_episodes_endpoints(self):
        obs_ref = "obs:" + "c" * 64
        source_id = "session-rollout:sess-01:abc"
        next_native = "ep:10:ep:019d0000-0000-7000-8000-000000000010"

        def handler(items, _frontier, _identity):
            item = items[0]
            if item["kind"] == "sources":
                return {
                    "kind": "metadata_batch",
                    "page": {
                        "state": {
                            "frontier": 77,
                            "data_identity": DATA_IDENTITY,
                            "effective_config_hash": CONFIG_HASH,
                        },
                        "items": [
                            {
                                "kind": "sources",
                                "page": {
                                    "query": item["query"],
                                    "state": "ready",
                                    "matching_count": 1,
                                    "next": None,
                                    "selection_ref": None,
                                    "records": [
                                        {
                                            "session_id": "sess-01",
                                            "source_instance_id": source_id,
                                            "source_revision": "b" * 64,
                                            "catalog_revision": 1,
                                            "body_state": "imported",
                                            "workspace_resolution_kind": "repository",
                                            "selection_basis": "catalogue",
                                            "prospective_repository_id": None,
                                            "prospective_worktree_id": None,
                                            "resolved_repository_id": "repo:01",
                                            "resolved_worktree_id": "wt:01",
                                            "workspace_hint": "/tmp/repo",
                                            "observed_end": None,
                                            "record_start": None,
                                            "origin_closed": False,
                                            "archived_through": 100,
                                            "earlier_through": None,
                                            "job_id": None,
                                            "job_state": None,
                                            "source_format": "codex_session_jsonl",
                                            "started_at_us": 1_700_000_000_000_000,
                                            "ended_at_us": 1_700_000_600_000_000,
                                            "file_size": 2048,
                                        }
                                    ],
                                },
                            }
                        ],
                    },
                }
            if item["kind"] == "session_episodes":
                ep_wm = 20 if item["after"] else 10
                return {
                    "kind": "metadata_batch",
                    "page": {
                        "state": {
                            "frontier": 77,
                            "data_identity": DATA_IDENTITY,
                            "effective_config_hash": CONFIG_HASH,
                        },
                        "items": [
                            {
                                "kind": "session_episodes",
                                "page": {
                                    "session_id": item["session_id"],
                                    "source_instance_id": item["source_instance_id"],
                                    "state": "ready",
                                    "episodes": [
                                        _sample_episode(
                                            f"ep:019d0000-0000-7000-8000-0000000000{ep_wm:02d}",
                                            f"rev:019d0000-0000-7000-8000-0000000000{ep_wm:02d}",
                                            ep_wm,
                                            obs_ref,
                                            label=f"phase-{ep_wm}",
                                        )
                                    ],
                                    "legacy_digests": [],
                                    "pending_uncut_count": 1,
                                    "matching_count": 2,
                                    "next": None if item["after"] else next_native,
                                },
                            }
                        ],
                    },
                }
            raise AssertionError(f"unexpected item {item}")

        app = App(FakeBackend(handler), "127.0.0.1:8765")
        import time as _time
        token = "t" * 64
        csrf = "c" * 64
        app.session = {
            "token": token,
            "csrf": csrf,
            "started": _time.monotonic(),
            "seen": _time.monotonic(),
        }

        async def post_api(body):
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
                "path": "/api/read",
                "raw_path": b"/api/read",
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

        # 1. Selecting one source in source_catalog automatically renders Episode timeline in detail_html.
        status, catalog_resp = asyncio.run(
            post_api(
                {
                    "kind": "source_catalog",
                    "query": {
                        "selection": {"kind": "all"},
                        "session_id": None,
                        "source_instance_id": source_id,
                        "unassigned_only": False,
                    },
                    "after": None,
                    "expected_frontier": None,
                }
            )
        )
        self.assertEqual(status, 200, catalog_resp)
        self.assertIn("phase-10", catalog_resp["detail_html"])
        self.assertIn("data-session-episodes-next", catalog_resp["detail_html"])

        # Extract the opaque cursor from the rendered HTML button and call kind=session_episodes for page 2.
        match = re.search(r'data-session-episodes-next="([^"]+)"', catalog_resp["detail_html"])
        self.assertIsNotNone(match)
        from html import unescape
        next_cursor = unescape(match.group(1))
        status2, page2 = asyncio.run(
            post_api(
                {
                    "kind": "session_episodes",
                    "session_id": "sess-01",
                    "source_instance_id": source_id,
                    "after": next_cursor,
                    "expected_frontier": "77",
                    "limit": 32,
                }
            )
        )
        self.assertEqual(status2, 200)
        self.assertIn("phase-20", page2["html"])
        self.assertIsNone(page2["next_cursor"])

        # 3. Bad limit returns HTTP 400.
        status_bad, _ = asyncio.run(
            post_api(
                {
                    "kind": "session_episodes",
                    "session_id": "sess-01",
                    "source_instance_id": source_id,
                    "limit": 99,
                }
            )
        )
        self.assertEqual(status_bad, 400)

    def test_pi_human_jsonl_and_rich_episode_detail_and_digest_title(self):
        from evertrace_web.memories import _body
        from evertrace_web.server import _human_jsonl

        user_row = _human_jsonl(
            json.dumps(
                {
                    "type": "message",
                    "timestamp": "2026-03-30T10:00:00Z",
                    "message": {"role": "user", "content": [{"type": "text", "text": "排查显存 OOM"}]},
                },
                ensure_ascii=False,
            )
        )
        self.assertEqual(user_row["role"], "user")
        self.assertEqual(user_row["label"], "用户")
        self.assertEqual(user_row["text"], "排查显存 OOM")
        self.assertFalse(user_row["is_meta"])

        tool_res = _human_jsonl(
            json.dumps(
                {
                    "type": "message",
                    "message": {
                        "role": "toolResult",
                        "toolName": "bash",
                        "isError": True,
                        "content": [{"type": "text", "text": "CUDA out of memory"}],
                    },
                }
            )
        )
        self.assertEqual(tool_res["role"], "tool")
        self.assertIn("bash", tool_res["label"])
        self.assertIn("失败", tool_res["label"])
        self.assertEqual(tool_res["text"], "CUDA out of memory")

        meta_row = _human_jsonl(
            json.dumps({"type": "model_change", "provider": "opencode-go", "modelId": "deepseek-v4.1-flash"})
        )
        self.assertEqual(meta_row["role"], "system")
        self.assertTrue(meta_row["is_meta"])
        self.assertIn("deepseek-v4.1-flash", meta_row["text"])

        # Truncated 512B/2048B Pi JSONL previews must still render readable labels/text instead of raw JSONL.
        trunc_assistant = _human_jsonl(
            '{"type":"message","id":"m9","timestamp":"2026-03-30T10:01:00Z",'
            '"message":{"role":"assistant","content":[{"type":"text","text":"已完成双教师评分\\n下一步执行导出'
        )
        self.assertEqual(trunc_assistant["role"], "assistant")
        self.assertEqual(trunc_assistant["label"], "助手")
        self.assertFalse(trunc_assistant["is_raw"])
        self.assertIn("已完成双教师评分\n下一步执行导出", trunc_assistant["text"])

        trunc_tool = _human_jsonl(
            '{"type":"message","id":"m10","message":{"role":"toolResult","toolName":"bash","isError":true,'
            '"content":[{"type":"text","text":"Traceback: OOM'
        )
        self.assertEqual(trunc_tool["role"], "tool")
        self.assertEqual(trunc_tool["label"], "工具返回 · bash · 失败")
        self.assertEqual(trunc_tool["text"], "Traceback: OOM")

        trunc_custom = _human_jsonl(
            '{"type":"custom","id":"c1","customType":"context-prune-index","data":{"items":[1,2,3'
        )
        self.assertEqual(trunc_custom["role"], "system")
        self.assertTrue(trunc_custom["is_meta"])
        self.assertIn("context-prune-index", trunc_custom["label"])

        # Semantic digest card prefers parent WorkEpisode phase_label over raw snake_case delta keys.
        digest_fields = {
            "status": "llm_enriched",
            "application": {
                "progress_delta": [{"label": "workspace_preflight", "value": "检查环境", "direct_refs": []}],
                "decision_delta": [{"label": "lr_choice", "value": "采用 lr=3e-4", "direct_refs": []}],
            },
        }
        ep_fields = {"phase_contract": {"phase_label": "学习率调优与显存恢复", "local_goal": "消除 OOM 并稳定收敛"}}
        preview, _ = _body("semantic_digest", digest_fields, False, episode_fields=ep_fields)
        self.assertEqual(preview["title"], "学习率调优与显存恢复")
        self.assertEqual(preview["excerpt"], "采用 lr=3e-4")

        # Rich WorkEpisode detail renders heading, inline digest, and readable dialogue turns.
        app = App(FakeBackend(lambda *_args: {"kind": "conflict"}), "127.0.0.1:8765")
        obs_ref = "obs:" + "d" * 64
        ep_val = {
            "phase_contract": {
                "phase_kind": "diagnose",
                "phase_label": "学习率调优与显存恢复",
                "local_goal": "定位并修复 60M 模型训练显存 OOM",
                "primary_targets": ["train.py"],
            },
            "lifecycle_status": "closed",
            "boundary_status": "confirmed",
            "open_loops": ["验证断点续训"],
            "semantic_digest_refs": ["sdig:019d0000-0000-7000-8000-000000000001"],
            "source_observation_refs": [obs_ref],
        }
        ep_html = app.templates.get_template("semantic_content.html").render(
            content={"kind": "work_episode", "value": ep_val},
            episode_digests=[
                {
                    "semantic_digest_id": "sdig:019d0000-0000-7000-8000-000000000001",
                    "status": "llm_enriched",
                    "created_at_us": 1_700_000_000_000_000,
                    "application": {
                        "completeness": "complete",
                        "decision_delta": [{"label": "降低学习率", "value": "改为 3e-4", "direct_refs": [obs_ref]}],
                        "failed_routes": [],
                        "outcome_delta": [],
                        "open_loops": [],
                        "resolved_items": [],
                        "progress_delta": [],
                    },
                }
            ],
            episode_turns=[{"obs_ref": obs_ref, "parsed": user_row, "truncated": False}],
        )
        self.assertIn("学习率调优与显存恢复", ep_html)
        self.assertIn("片段摘要", ep_html)
        self.assertIn("片段对话与操作明细", ep_html)
        self.assertIn("排查显存 OOM", ep_html)


if __name__ == "__main__":
    unittest.main()
