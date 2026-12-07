"""ASGI, backend wire-contract, and template tests for Dream Mechanical Forgetting UI."""

import asyncio
import json
from pathlib import Path
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evertrace_web.backend import Backend, BackendError  # noqa: E402
from evertrace_web.server import App, present_detail  # noqa: E402

CONFIG_HASH = "a" * 64
ATOM_ID = "atom:019d0000-0000-7000-8000-000000000030"
ATOM_REV_ID = "019d0000-0000-7000-8000-000000000031"
REQ_ID = "019d0000-0000-7000-8000-0000000000ff"


class _StubBackend:
    def __init__(self):
        self.calls = []

    async def wake_memory(self, request_id, expected_frontier, target):
        self.calls.append((request_id, expected_frontier, target))
        return {
            "status": "applied",
            "current_revision_ref": ATOM_REV_ID,
            "audit_event_ref": f"vitality:wake:{ATOM_ID}:100",
        }


async def _post_json(app, path, body):
    token = "t" * 64
    csrf = "c" * 64
    now = time.monotonic()
    app.session = {"token": token, "csrf": csrf, "started": now, "seen": now}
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
    }
    await app(scope, receive, send)
    status = next(m["status"] for m in messages if m["type"] == "http.response.start")
    body_bytes = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
    return status, json.loads(body_bytes.decode("utf-8"))


class MechanicalForgettingUiTests(unittest.TestCase):
    def test_memory_query_normalizes_vitality_in_canonical_field_order(self):
        backend = Backend("/tmp/unused.sock", CONFIG_HASH)
        q = backend._memory_query({"kind": "facts_and_constraints", "vitality": "dormant"})
        self.assertEqual(
            list(q.keys()),
            [
                "selection",
                "include_global",
                "kind",
                "order",
                "epistemic_status",
                "authority",
                "atom_lifecycle",
                "vitality",
                "time_range",
            ],
        )
        self.assertEqual(q["vitality"], "dormant")
        with self.assertRaises(BackendError):
            backend._memory_query({"vitality": "invalid"})

    def test_wake_memory_route_validates_target_and_forwards_to_backend(self):
        stub = _StubBackend()
        app = App(stub, "127.0.0.1:8765")

        status, data = asyncio.run(
            _post_json(
                app,
                "/api/wake-memory",
                {
                    "request_id": REQ_ID,
                    "frontier": "42",
                    "target": {"kind": "atom", "atom_id": ATOM_ID},
                },
            )
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "applied")
        self.assertEqual(stub.calls, [(REQ_ID, 42, {"kind": "atom", "atom_id": ATOM_ID})])

        # Core membership is exempt and cannot be woken via wake-memory.
        bad_status, _ = asyncio.run(
            _post_json(
                app,
                "/api/wake-memory",
                {
                    "request_id": REQ_ID,
                    "frontier": "42",
                    "target": {
                        "kind": "core_membership",
                        "core_membership_id": "coremem:019d0000-0000-7000-8000-000000000099",
                    },
                },
            )
        )
        self.assertEqual(bad_status, 400)

    def test_list_and_detail_templates_render_vitality_badges_and_wake_button(self):
        app = App(_StubBackend(), "127.0.0.1:8765")
        dormant_item = {
            "stable_key": f"atom:{ATOM_ID}",
            "object_kind": "atom_revision",
            "object_ref": ATOM_ID,
            "revision_ref": ATOM_REV_ID,
            "lifecycle": "active",
            "epistemic": "unverified",
            "authority": "agent_inferred",
            "publication_state": None,
            "scope_ref": None,
            "vitality_state": "dormant",
            "vitality_reason": "idle_expired",
            "proposal": None,
            "reading_preview": {"state": "ready", "title": "旧缓存规则", "excerpt": "摘要", "origin": "stored_value"},
        }
        list_html = app.templates.get_template("list.html").render(
            items=[dormant_item], empty_message="空"
        )
        self.assertIn("已休眠", list_html)
        self.assertIn("memory-item-muted", list_html)

        detail_out = present_detail(
            app.templates,
            {"kind": "detail", "items": [dormant_item]},
            "explorer",
        )
        self.assertIn("data-wake-memory", detail_out["html"])
        self.assertIn("唤醒恢复", detail_out["html"])
        self.assertIn("长期未用休眠", detail_out["html"])

        active_item = {**dormant_item, "vitality_state": "active", "vitality_reason": None}
        active_out = present_detail(
            app.templates,
            {"kind": "detail", "items": [active_item]},
            "explorer",
        )
        self.assertNotIn("data-wake-memory", active_out["html"])


if __name__ == "__main__":
    unittest.main()
