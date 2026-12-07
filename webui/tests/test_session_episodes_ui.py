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

        # Timeline cards stay compact (no inline expanded delta groups); clicking opens digest detail.
        self.assertNotIn('data-delta-field="decision_delta"', html)
        self.assertNotIn("episode-approach-fold", html)
        self.assertIn('data-card-kind="semantic_digest"', html)
        self.assertIn("episode-insight-preview", html)
        self.assertIn("决定 1 · 未走通 1 · 结果 1 · 未解决 1 · 已解决 1 · 进展 1", html)
        self.assertIn("待整理消息 3 条", html)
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
        self.assertIn('data-card-kind="semantic_digest"', legacy_html)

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
        tool_row_1 = {"role": "tool", "label": "工具调用", "text": "bash: pytest -q", "is_meta": False}
        tool_row_2 = {"role": "tool", "label": "工具结果", "text": "12 passed", "is_meta": False}
        assistant_row = {"role": "assistant", "label": "助手", "text": "已定位 OOM 原因并调低 batch size。", "is_meta": False}
        ep_html = app.templates.get_template("semantic_content.html").render(
            content={"kind": "work_episode", "value": ep_val},
            episode_digests=[
                {
                    "semantic_digest_id": "sdig:019d0000-0000-7000-8000-000000000001",
                    "status": "llm_enriched",
                    "created_at_us": 1_700_000_000_000_000,
                    "application": {
                        "completeness": "complete",
                        "key_insight": "降低 batch size 解决显存 OOM",
                        "outcome_score": 90,
                        "decision_delta": [{"label": "降低学习率", "value": "改为 3e-4", "direct_refs": [obs_ref]}],
                        "failed_routes": [],
                        "outcome_delta": [],
                        "open_loops": [],
                        "resolved_items": [],
                        "progress_delta": [],
                    },
                }
            ],
            episode_turns=[
                {"obs_ref": obs_ref, "parsed": user_row, "truncated": False},
                {"obs_ref": obs_ref, "parsed": tool_row_1, "truncated": False},
                {"obs_ref": obs_ref, "parsed": tool_row_2, "truncated": False},
                {"obs_ref": obs_ref, "parsed": assistant_row, "truncated": False},
            ],
        )
        self.assertIn("学习率调优与显存恢复", ep_html)
        self.assertIn("片段摘要", ep_html)
        self.assertIn("打开完整摘要", ep_html)
        self.assertNotIn("episode-delta-group", ep_html)
        self.assertIn("片段对话与操作明细", ep_html)
        self.assertIn("排查显存 OOM", ep_html)
        self.assertIn("已定位 OOM 原因并调低 batch size。", ep_html)
        self.assertIn('<details class="compact-meta tool-run-fold">', ep_html)
        self.assertIn("工具调用与输出（2 条 · 点击展开明细）", ep_html)

    def test_anti_flicker_frontier_advancement_and_stable_overview_html(self):
        from evertrace_web.memories import read_overview
        from evertrace_web.sources import read_source_archive

        # 1. read_source_archive allows harmless frontier advancement on final recheck
        # while still failing closed on data_identity replacement or access revocation.
        query = {
            "kind": "records",
            "source_instance_id": "session-pi:s1",
            "source_revision": "b" * 64,
            "from_sequence": None,
            "until_sequence": None,
        }
        rec = {
            "stable_key": "obs:" + "1" * 64,
            "observation_id": "obs:" + "1" * 64,
            "receipt_id": "src:" + "2" * 64,
            "source_sequence": 1,
            "event_time_us": 1_700_000_000_000_000,
            "recorded_at_us": 1_700_000_000_000_000,
            "source_role": "user",
            "presentation": "inline",
            "default_retrieval_suppressed": False,
        }
        archive_calls = {"batch": 0}

        class ArchiveBackend:
            async def read_batch(self, items, frontier=None, identity=None):
                archive_calls["batch"] += 1
                # Final recheck sees higher frontier (105 > 100) with same data_identity and entries.
                cur_frontier = 100 if archive_calls["batch"] == 1 else 105
                if frontier is not None and frontier != cur_frontier:
                    return {"kind": "conflict"}
                return {
                    "kind": "metadata_batch",
                    "page": {
                        "state": {
                            "frontier": cur_frontier,
                            "data_identity": DATA_IDENTITY,
                            "effective_config_hash": CONFIG_HASH,
                        },
                        "items": [
                            {
                                "kind": "archive",
                                "page": {
                                    "query": items[0]["query"],
                                    "state": "ready",
                                    "entries": {"kind": "records", "records": [rec]},
                                    "progress": None,
                                    "matching_count": 1,
                                    "next": None,
                                },
                            }
                        ],
                    },
                }

            async def read_source_window(self, *_args, **_kwargs):
                return {
                    "kind": "source_window",
                    "page": {
                        "state": {
                            "frontier": 102,
                            "data_identity": DATA_IDENTITY,
                            "effective_config_hash": CONFIG_HASH,
                        },
                        "content_state": "ready",
                        "default_retrieval_suppressed": False,
                        "source": {
                            "source_instance_ref": query["source_instance_id"],
                            "source_revision": query["source_revision"],
                            "observation_ref": rec["observation_id"],
                            "receipt_ref": rec["receipt_id"],
                        },
                        "window": {"start": 0, "end": 5, "total_bytes": 5, "text": "hello"},
                    },
                }

        res = asyncio.run(read_source_archive(ArchiveBackend(), query))
        self.assertEqual(res["kind"], "source_archive")
        self.assertEqual(res["page"]["frontier"], 105)
        self.assertEqual(res["page"]["entries"]["records"][0]["preview"], "hello")

        # 2. read_overview transparently retries a transient mid-write conflict when expected_frontier=None.
        overview_attempts = {"calls": 0}

        class OverviewBackend:
            def _overview_query(self, q):
                return {
                    "selection": {"kind": "all"},
                    "include_global": False,
                    "time_range": None,
                    "limit": 16,
                    **q,
                }

            async def read_batch(self, items, frontier=None, identity=None):
                overview_attempts["calls"] += 1
                # Fail on the second batch of attempt 1, succeed cleanly on attempt 2.
                if overview_attempts["calls"] == 2:
                    return {"kind": "conflict"}
                out_items = []
                for item in items:
                    if item["kind"] == "memories":
                        out_items.append(
                            {
                                "kind": "memories",
                                "page": {
                                    "scope_available": True,
                                    "counts_complete": True,
                                    "matching_count": 0,
                                    "records": [],
                                },
                            }
                        )
                    elif item["kind"] == "work":
                        out_items.append(
                            {
                                "kind": "work",
                                "page": {
                                    "scope_available": True,
                                    "counts_complete": True,
                                    "loop_count": 0,
                                    "records": [],
                                    "llm_enabled": True,
                                    "episode_enrichment_enabled": True,
                                    "no_inputs": True,
                                    "open_work_count": 0,
                                    "last_run": None,
                                },
                            }
                        )
                    else:
                        out_items.append(
                            {
                                "kind": "review",
                                "page": {
                                    "scope_available": True,
                                    "counts_complete": True,
                                    "matching_count": 0,
                                    "records": [],
                                    "metadata_only_refs": [],
                                    "reasons": {},
                                },
                            }
                        )
                return {
                    "kind": "metadata_batch",
                    "page": {
                        "state": {
                            "frontier": 55,
                            "data_identity": DATA_IDENTITY,
                            "effective_config_hash": CONFIG_HASH,
                        },
                        "items": out_items,
                    },
                }

        ov = asyncio.run(read_overview(OverviewBackend(), {}))
        self.assertEqual(ov["kind"], "memory_overview")
        self.assertEqual(ov["page"]["frontier"], 55)

        # 3. overview.html is byte-identical across different observed_at_us at the same frontier.
        app = App(FakeBackend(lambda *_args: {"kind": "conflict"}), "127.0.0.1:8765")
        p1 = {**ov["page"], "observed_at_us": 1_700_000_000_000_000}
        p2 = {**ov["page"], "observed_at_us": 1_700_000_005_000_000}
        h1 = app.templates.get_template("overview.html").render(page=p1)
        h2 = app.templates.get_template("overview.html").render(page=p2)
        self.assertEqual(h1, h2)
        self.assertIn("data-overview-observed", h1)

    def test_rich_digest_renders_insight_score_foldable_approach_and_backward_compat(self):
        from evertrace_web.memories import _body

        app = App(FakeBackend(lambda *_args: {"kind": "conflict"}), "127.0.0.1:8765")
        obs = "obs:019d0000-0000-7000-8000-000000000099"
        rich_ep = _sample_episode("ep:1", "rev:1", 2, obs)
        rich_ep["digests"][0]["key_insight"] = "Use <script>alert(1)</script> lock ordering"
        rich_ep["digests"][0]["approach"] = "1. Reproduce deadlock\n2. Apply <b>lock_a < lock_b</b>"
        rich_ep["digests"][0]["outcome_score"] = 88
        rich_ep["digests"][0]["decision_delta"] = [{"label": "rule", "value": "lock_a first"}]

        legacy_ep = _sample_episode("ep:2", "rev:2", 3, obs)
        legacy_ep["digests"][0].pop("key_insight", None)
        legacy_ep["digests"][0].pop("approach", None)
        legacy_ep["digests"][0].pop("outcome_score", None)

        html = app.templates.get_template("session_episodes_items.html").render(
            timeline={
                "state": "ready",
                "episodes": [rich_ep, legacy_ep],
                "has_more": False,
                "next_after": None,
            },
            start_index=2,
            descending=True,
        )
        self.assertIn("episode-insight-preview", html)
        self.assertIn("digest-score-pill", html)
        self.assertIn("88%", html)
        self.assertIn('data-card-kind="semantic_digest"', html)
        self.assertNotIn("episode-approach-fold", html)
        self.assertNotIn("episode-delta-group", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertNotIn("<b>lock_a", html)

        detail_html = app.templates.get_template("semantic_content.html").render(
            content={
                "kind": "digest",
                "value": {
                    "status": "llm_enriched",
                    "created_at_us": 1_700_000_000_000_000,
                    "model_id": "test-model",
                    "from_watermark": 1,
                    "to_watermark": 2,
                    "trigger": "episode_finalization",
                    "selected_direct_refs": [obs],
                    "application": {
                        "completeness": "complete",
                        "key_insight": rich_ep["digests"][0]["key_insight"],
                        "approach": rich_ep["digests"][0]["approach"],
                        "outcome_score": 88,
                        "decision_delta": rich_ep["digests"][0]["decision_delta"],
                        "failed_routes": [],
                        "outcome_delta": [],
                        "open_loops": [],
                        "resolved_items": [],
                        "progress_delta": [],
                        "omissions": [],
                        "candidates": [],
                    },
                },
            },
            digest_episode=None,
        )
        self.assertIn("detail-insight-box", detail_html)
        self.assertIn("episode-approach-body", detail_html)
        self.assertIn("88%", detail_html)
        self.assertIn('<details class="compact-meta semantic-section digest-deltas-fold">', detail_html)
        self.assertIn("结构化条目拆解（共 1 项：决定 1）", detail_html)
        self.assertNotIn("<script>alert(1)</script>", detail_html)

        rich_preview, _ = _body(
            "semantic_digest",
            {"status": "llm_enriched", "application": rich_ep["digests"][0]},
            False,
        )
        self.assertEqual(rich_preview["excerpt"], "Use <script>alert(1)</script> lock ordering")

        legacy_preview, _ = _body(
            "semantic_digest",
            {"status": "llm_enriched", "application": legacy_ep["digests"][0]},
            False,
        )
        self.assertIn("use 3e-4", legacy_preview["excerpt"])

    def test_proposal_review_references_dedup_sdig_links_and_badges(self):
        from evertrace_web.memories import _body
        app = App(FakeBackend(lambda *_args: {"kind": "conflict"}), "127.0.0.1:8765")
        obs_ref = "obs:019d0000-0000-7000-8000-000000000001"
        sdig_ref = "sdig:019d0000-0000-7000-8000-000000000002"
        prop_id = "proposal:019d0000-0000-7000-8000-000000000003"
        rev_id = "019d0000-0000-7000-8000-000000000004"

        draft = {
            "kind": "constraint",
            "epistemic_status": "not_applicable",
            "value": {
                "text": "未盲审的竞争段禁止自动作为强负例。",
                "subject": "负例策略",
                "predicate": "禁止",
                "object": "未盲审竞争段直接当负例",
                "qualifiers": [],
                "critical_revision_refs": [],
            },
            "scope": {"kind": "repository", "repository_instance_id": "repo:1"},
            "applicability_expr": {"kind": "always"},
            "validity_interval": {"valid_from_us": 1_700_000_000_000_000, "valid_until_us": None},
            "provenance": ["llm_derived"],
            "source_observation_refs": [],
            "evidence_refs": [obs_ref],
            "supersedes_revision_refs": [],
            "supports_revision_refs": [],
            "contradicts_revision_refs": [],
        }
        proposal_obj = {
            "proposal_id": prop_id,
            "proposal_revision_id": rev_id,
            "target_kind": "atom",
            "target_id": None,
            "base_revision_id": None,
            "operation": "create",
            "source_cohort_refs": [obs_ref],
            "evidence_refs": [sdig_ref],
            "eligibility": "manual_required",
            "status": "pending",
            "waiting_on": [],
            "review_reason": None,
            "payload": {"kind": "atom", "value": {"operation": "create", "draft": draft}},
        }
        review_html = app.templates.get_template("proposal_review.html").render(
            item={
                "proposal": {
                    "proposal_id": prop_id,
                    "current_revision_id": rev_id,
                    "fingerprint": "ab" * 32,
                    "operation": "create",
                    "target_kind": "atom",
                    "target_id": None,
                    "base_revision_id": None,
                    "status": "pending",
                    "eligibility": "manual_required",
                    "source_cohort_refs": [obs_ref],
                },
                "proposal_review": {
                    "proposal": proposal_obj,
                    "plain_accept_eligible": True,
                    "merge_and_accept_eligible": False,
                },
                "proposal_base": None,
            },
            frontier="42",
            base_comparison=None,
            confirmation_digest=None,
            acceptance_request_id=None,
            disposition_request_id=None,
            web_edit_available=False,
            web_support_repair=False,
            core_anchor=None,
            core_review_pair=None,
            usage_continuing=False,
        )
        # sdig: must be a clickable semantic_digest pill, and obs: must not be duplicated verbatim.
        self.assertIn(f'data-link-key="{sdig_ref}"', review_html)
        self.assertIn('data-kind="semantic_digest"', review_html)
        self.assertEqual(review_html.count(f'data-link-key="{obs_ref}"'), 1)
        self.assertIn("原生来源集合与上方草案证据引用一致（共 1 项）", review_html)
        self.assertIn("类型：约束", review_html)

        preview, _ = _body(
            "revision_proposal_revision",
            {"payload": proposal_obj["payload"]},
            False,
        )
        self.assertEqual(preview["badge"], "constraint")
        cards_html = app.templates.get_template("observations.html").render(
            items=[{
                "row_id": f"object:revision_proposal_revision:{rev_id}",
                "object_kind": "revision_proposal_revision",
                "object_id": prop_id,
                "current_revision_id": rev_id,
                "lifecycle": None,
                "pending_proposal": {
                    "status": "pending",
                    "operation": "create",
                    "target_kind": "atom",
                    "eligibility": "manual_required",
                },
                "reading_preview": preview,
            }],
            surface="inbox",
            automatic=False,
            continued=False,
        )
        self.assertIn('<span class="type-pill type-pill-atom">记忆提案</span>', cards_html)
        self.assertIn('<span class="badge subtype-badge">约束</span>', cards_html)

        proc_preview, _ = _body(
            "revision_proposal_revision",
            {
                "payload": {
                    "kind": "procedure",
                    "value": {
                        "operation": "create",
                        "draft": {
                            "title": "双证来源准入筛查流程",
                            "summary": "先冻源再门禁。",
                            "kind": "workflow",
                            "scope": {"kind": "global"},
                        },
                    },
                }
            },
            False,
        )
        self.assertEqual(proc_preview["badge"], "workflow")
        proc_rev_preview, _ = _body(
            "procedure_revision",
            {"draft": {"title": "回归护栏", "summary": "阻断异常", "kind": "guardrail", "scope": {"kind": "global"}}},
            False,
        )
        self.assertEqual(proc_rev_preview["badge"], "guardrail")
        list_html = app.templates.get_template("list.html").render(
            items=[
                {
                    "stable_key": f"object:revision_proposal_revision:{rev_id}",
                    "object_kind": "revision_proposal_revision",
                    "object_ref": prop_id,
                    "revision_ref": rev_id,
                    "proposal": {
                        "status": "pending",
                        "operation": "create",
                        "eligibility": "manual_required",
                        "target_kind": "procedure",
                    },
                    "reading_preview": proc_preview,
                    "scope_ref": None,
                    "authority": None,
                    "source_event_seq": 100,
                },
                {
                    "stable_key": f"object:revision_proposal_revision:{rev_id}:2",
                    "object_kind": "revision_proposal_revision",
                    "object_ref": prop_id,
                    "revision_ref": rev_id,
                    "proposal": {
                        "status": "pending",
                        "operation": "replace",
                        "eligibility": "manual_required",
                        "target_kind": "atom",
                    },
                    "reading_preview": preview,
                    "scope_ref": None,
                    "authority": None,
                    "source_event_seq": 99,
                },
                {
                    "stable_key": "object:procedure:1",
                    "object_kind": "procedure_revision",
                    "object_ref": "proc:1",
                    "revision_ref": rev_id,
                    "proposal": None,
                    "publication_state": "active_stable",
                    "reading_preview": proc_rev_preview,
                    "scope_ref": None,
                    "authority": None,
                    "source_event_seq": 98,
                },
            ],
            empty_message="empty",
        )
        self.assertIn('<span class="type-pill type-pill-procedure" title="revision_proposal_revision">方法提案</span>', list_html)
        self.assertIn('<span class="badge subtype-badge">工作流</span>', list_html)
        self.assertIn('<span class="type-pill type-pill-atom" title="revision_proposal_revision">记忆提案</span>', list_html)
        self.assertIn('<span class="badge subtype-badge">约束</span>', list_html)
        self.assertIn('<span class="badge">替换</span>', list_html)
        self.assertIn('<span class="type-pill type-pill-procedure" title="procedure_revision">方法</span>', list_html)
        self.assertIn('<span class="badge subtype-badge">护栏</span>', list_html)
        self.assertIn('class="layer-tag layer-tag-l2"', list_html)

        def _row(kind, ref, seq, proposal=None):
            return {
                "stable_key": f"object:{kind}:{seq}", "object_kind": kind, "object_ref": ref,
                "revision_ref": rev_id, "proposal": proposal, "publication_state": None,
                "epistemic": None, "reading_preview": None, "scope_ref": None,
                "authority": None, "source_event_seq": seq,
            }

        core_prop = {"status": "pending", "operation": "create", "eligibility": "manual_required", "target_kind": "core_membership"}
        layer_list_html = app.templates.get_template("list.html").render(
            items=[
                _row("source_observation", "obs:1", 10),
                _row("semantic_digest", "sdig:1", 11),
                _row("core_membership", "coremem:1", 12),
                _row("revision_proposal_revision", prop_id, 13, core_prop),
                _row("attempt", "att:1", 14),
            ],
            empty_message="empty",
        )
        self.assertIn('class="layer-tag layer-tag-l0"', layer_list_html)
        self.assertIn('class="layer-tag layer-tag-l1"', layer_list_html)
        self.assertEqual(layer_list_html.count('class="layer-tag layer-tag-l3"'), 2)
        self.assertNotIn("layer-tag-l2", layer_list_html)

        from evertrace_web.search import (
            CONTEXT_FIELDS, CONTEXT_FIELD_HINTS,
            DEFAULTS as SEARCH_DEFAULTS, OPTIONS as SEARCH_OPTIONS,
        )
        index_html = app.templates.get_template("index.html").render(
            search_options=SEARCH_OPTIONS, search_defaults=SEARCH_DEFAULTS,
            search_context_fields=CONTEXT_FIELDS, search_context_field_hints=CONTEXT_FIELD_HINTS,
        )
        self.assertIn('id="proposal-history-revision" type="text" maxlength="64"', index_html)
        self.assertIn('class="layer-legend"', index_html)
        self.assertIn("L2/L3 事实与约束", index_html)
        self.assertNotIn('value="references"', index_html)

        search_html = app.templates.get_template("search_results.html").render(
            messages=[],
            hits=[{"candidate_id": "c1", "object_kind": "semantic_digest", "row_variant": "semantic_digest", "source_ref": "sdig:1"}],
            candidates={"c1": {"text": "摘要内容"}}, citations={},
            types=SEARCH_OPTIONS["object_kind"][1], order={}, view=None,
            status="complete", projection=10, authority=10,
        )
        self.assertIn('class="layer-tag layer-tag-l1"', search_html)
        self.assertIn('<span class="type-pill">片段摘要</span>', search_html)
        self.assertNotIn('<span class="type-pill">L1 片段摘要</span>', search_html)

        detail_html = app.templates.get_template("detail.html").render(
            items=[{
                **_row("core_membership", "coremem:1", 12),
                "semantic_detail": None, "evidence_detail": None, "source_context": None,
            }],
            correction_request_id=None, suspend_request_id=None,
        )
        self.assertIn('class="layer-tag layer-tag-l3"', detail_html)
        self.assertIn("L3 核心规则", detail_html)

        sources_html = app.templates.get_template("sources.html").render(
            status="ready", matching_count=1,
            items=[{**_row("source_observation", "obs:1", 10), "lifecycle": None}],
            unavailable=[],
        )
        self.assertIn('class="layer-tag layer-tag-l0"', sources_html)

        zero = {"count": 0, "basis": "exact"}
        overview_html = app.templates.get_template("overview.html").render(page={
            "frontier": 42, "scope_available": True, "complete": True,
            "summary_count": zero, "formal_count": zero, "loop_count": zero, "review_count": zero,
            "summaries": [], "changes": [], "unresolved": [], "reviews": [],
            "review_reasons": {}, "generation": {"observations": [], "last_run": None},
        })
        self.assertIn('class="layer-tag layer-tag-l1"', overview_html)
        self.assertIn('class="layer-tag layer-tag-l2"', overview_html)

        review_html = app.templates.get_template("proposal_review.html").render(
            item={
                "proposal": {
                    "proposal_id": prop_id, "current_revision_id": rev_id, "fingerprint": "0" * 64,
                    "operation": "create", "target_kind": "procedure", "target_id": None,
                    "base_revision_id": None, "status": "pending", "eligibility": "manual_required",
                },
                "proposal_review": None,
            },
            frontier=42, base_comparison=None, acceptance_request_id=None,
        )
        self.assertIn("L2 方法提案", review_html)

        history_html = app.templates.get_template("proposal_history.html").render(proposal={
            "proposal_id": prop_id, "proposal_revision_id": rev_id, "parent_proposal_revision_id": None,
            "base_revision_id": None, "status": "pending", "operation": "create",
            "target_kind": "core_membership", "payload": {"kind": "core_membership", "value": {}},
            "review_reason": None, "source_cohort_refs": [], "evidence_refs": [],
            "waiting_on": [], "acceptance": None,
        })
        self.assertIn('class="layer-tag layer-tag-l3"', history_html)
        self.assertIn("L3 规则提案", history_html)

    def test_read_record_detail_single_window_and_multichunk(self):
        from evertrace_web.content import read_record_detail

        small_payload = json.dumps({"ok": True, "text": "hello"}).encode("utf-8")
        medium_payload = json.dumps({"ok": True, "text": "m" * 10000}).encode("utf-8")
        large_payload = json.dumps({"ok": True, "text": "x" * 70000}).encode("utf-8")

        class WindowBackend:
            def __init__(self, raw):
                self.raw = raw
                self.calls = []

            async def read_record_window(self, reference, revision, field=None, byte_range=None, data_identity=None, selection=None):
                self.calls.append((field, byte_range))
                window = None
                if field == {"kind": "json"}:
                    start = byte_range["offset"]
                    end = min(start + byte_range["length"], len(self.raw))
                    window = {
                        "start": start,
                        "end": end,
                        "total_bytes": len(self.raw),
                        "text": self.raw[start:end].decode("utf-8"),
                    }
                return {
                    "kind": "record_window",
                    "page": {
                        "state": {"frontier": 10, "data_identity": DATA_IDENTITY, "effective_config_hash": CONFIG_HASH},
                        "metadata": {
                            "row_id": reference,
                            "object_id": "proposal:1",
                            "object_kind": "revision_proposal_revision",
                            "current_revision_id": revision,
                        },
                        "selection": {
                            "object_kind": "revision_proposal_revision",
                            "object_ref": "proposal:1",
                            "revision_ref": revision,
                            "source_event_seq": 10,
                        },
                        "content_state": "ready",
                        "info": {"kind": "record"},
                        "window": window,
                    },
                }

        small_backend = WindowBackend(small_payload)
        small_res = asyncio.run(
            read_record_detail(small_backend, "row:1", 5, "rev:1", "revision_proposal_revision")
        )
        self.assertEqual(len(small_backend.calls), 1)
        self.assertEqual(small_res["items"][0]["semantic_detail"]["content"]["value"], {"ok": True, "text": "hello"})

        medium_backend = WindowBackend(medium_payload)
        medium_res = asyncio.run(
            read_record_detail(medium_backend, "row:1", 5, "rev:1", "revision_proposal_revision")
        )
        self.assertEqual(len(medium_backend.calls), 1)
        self.assertEqual(len(medium_res["items"][0]["semantic_detail"]["content"]["value"]["text"]), 10000)

        large_backend = WindowBackend(large_payload)
        large_res = asyncio.run(
            read_record_detail(large_backend, "row:1", 5, "rev:1", "revision_proposal_revision")
        )
        self.assertEqual(len(large_backend.calls), 3)
        self.assertEqual(large_backend.calls[-1], (None, None))
        self.assertEqual(len(large_res["items"][0]["semantic_detail"]["content"]["value"]["text"]), 70000)

    def test_template_cache_capacity_and_review_preview_cache_invalidation(self):
        from evertrace_web.memories import clear_fields_cache
        from evertrace_web.server import App

        class FakeBackend:
            def __init__(self):
                self.cache_epoch = 0
                self.calls = 0

            async def read_exact(self, revision):
                self.calls += 1
                return {
                    "kind": "stored_fields",
                    "page": {
                        "state": {"frontier": 10, "data_identity": DATA_IDENTITY, "effective_config_hash": CONFIG_HASH},
                        "selection": {
                            "object_kind": "revision_proposal_revision",
                            "object_ref": "proposal:1",
                            "revision_ref": revision,
                            "source_event_seq": 10,
                        },
                        "content_state": "ready",
                        "fields": {"payload": {"kind": "atom", "value": {"draft": {"value": {"subject": "S", "text": "T"}}}}},
                        "fields_complete": True,
                    },
                }

        clear_fields_cache()
        backend = FakeBackend()
        app = App(backend, "127.0.0.1:18499")
        self.assertGreaterEqual(app.templates.cache.capacity, 64)
        rows = [{"object_kind": "revision_proposal_revision", "current_revision_id": "rev-1"}]
        asyncio.run(app._enrich_observation_previews(rows))
        asyncio.run(app._enrich_observation_previews(rows))
        self.assertEqual(backend.calls, 1)
        backend.cache_epoch += 1
        asyncio.run(app._enrich_observation_previews(rows))
        self.assertEqual(backend.calls, 2)


if __name__ == "__main__":
    unittest.main()
