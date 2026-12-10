"""ASGI, backend wire-contract, and template tests for Deep Dream and Procedure Merge/Deprecate UI."""

import asyncio
import json
from pathlib import Path
import re
import sys
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from evertrace_web.backend import Backend, BackendError  # noqa: E402
from evertrace_web.memories import _body as memory_preview_body  # noqa: E402
from evertrace_web.review import read_base_comparison  # noqa: E402
from evertrace_web.server import App, present_detail  # noqa: E402


CONFIG_HASH = "a" * 64
DATA_IDENTITY = {"database_device": 1, "database_inode": 2, "incarnation": 3}
REPO_ID = "repo:019d0000-0000-7000-8000-000000000001"
JOB_ID = "019d0000-0000-7000-8000-0000000000aa"
PROPOSAL_ID = "proposal:019d0000-0000-7000-8000-000000000010"
PROPOSAL_REV_ID = "019d0000-0000-7000-8000-000000000011"
PROC_ID = "proc:019d0000-0000-7000-8000-000000000020"
PROC_REV_A = "019d0000-0000-7000-8000-000000000021"
PROC_REV_B = "019d0000-0000-7000-8000-000000000022"
ATOM_ID = "atom:019d0000-0000-7000-8000-000000000030"
ATOM_REV_ID = "019d0000-0000-7000-8000-000000000031"
DIGEST_1 = "sdig:019d0000-0000-7000-8000-000000000041"
DIGEST_2 = "sdig:019d0000-0000-7000-8000-000000000042"
DIGEST_HEX = "d" * 64


def _make_session(app):
    token = "t" * 64
    csrf = "c" * 64
    now = time.monotonic()
    app.session = {"token": token, "csrf": csrf, "started": now, "seen": now}
    return token, csrf


async def _send_http(
    app,
    method,
    path,
    body=None,
    *,
    authenticated=True,
    origin="http://127.0.0.1:8765",
    web_header="1",
    csrf_override=None,
):
    token, csrf = _make_session(app) if authenticated else ("", "")
    raw = b"" if body is None else json.dumps(body).encode("utf-8")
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

    headers = [(b"host", b"127.0.0.1:8765")]
    if origin is not None:
        headers.append((b"origin", origin.encode()))
    if body is not None:
        headers.append((b"content-type", b"application/json"))
        headers.append((b"content-length", str(len(raw)).encode()))
    if authenticated:
        headers.append((b"cookie", f"{app.cookie}={token}".encode()))
    if web_header is not None:
        headers.append((b"x-evertrace-web", web_header.encode()))
    csrf_val = csrf if csrf_override is None else csrf_override
    if csrf_val is not None:
        headers.append((b"x-evertrace-csrf", csrf_val.encode()))

    scope = {
        "type": "http",
        "http_version": "1.1",
        "method": method,
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers,
        "client": ("127.0.0.1", 55555),
        "server": ("127.0.0.1", 8765),
    }
    await app(scope, receive, send)
    status = next(m["status"] for m in messages if m["type"] == "http.response.start")
    payload = b"".join(m.get("body", b"") for m in messages if m["type"] == "http.response.body")
    return status, json.loads(payload) if payload else None


def _sample_procedure_draft(title="合并后排障流程"):
    return {
        "title": title,
        "summary": "统一后的构建与回归排查流程。",
        "kind": "workflow",
        "scope": {"kind": "repository", "repository_instance_id": REPO_ID},
        "when": {
            "stage": "diagnose",
            "goals": ["排查失败测试"],
            "targets": ["pytest"],
            "signals": ["exit code != 0"],
            "requires": [],
            "excludes": [],
        },
        "condition_ir_version": 1,
        "applicability_expr": {"kind": "always"},
        "avoid_expr": {"kind": "never"},
        "completion_expr": {"kind": "always"},
        "actions": {
            "stages": ["先运行最窄失败测试", "定位根因并验证修复"],
            "branches": [],
            "avoid": ["盲目修改无关模块"],
        },
        "stage_alignment": None,
        "done": {
            "success": ["目标测试通过"],
            "abort": ["依赖环境不可用"],
            "verify": ["运行 pytest webui/tests -q"],
        },
        "pitfalls": ["不要跳过回归检查"],
        "evidence_refs": [DIGEST_1, DIGEST_2],
        "support_revision_refs": [],
    }


def _sample_procedure_proposal_result(operation, payload_value, *, review_reason="deep_dream_v1"):
    proposal = {
        "proposal_id": PROPOSAL_ID,
        "proposal_revision_id": PROPOSAL_REV_ID,
        "target_kind": "procedure",
        "target_id": PROC_ID,
        "base_revision_id": PROC_REV_A,
        "operation": operation,
        "payload": {"kind": "procedure", "value": payload_value},
        "evidence_refs": [DIGEST_1, DIGEST_2],
        "source_cohort_refs": [DIGEST_1, DIGEST_2],
        "eligibility": "manual_required",
        "status": "pending",
        "fingerprint": list(range(32)),
        "review_reason": review_reason,
        "waiting_on": [],
    }
    base_draft = _sample_procedure_draft("旧排障流程")
    base_detail = {
        "state": "ready",
        "revision_ref": PROC_REV_A,
        "content": {"kind": "procedure", "value": {"procedure_id": PROC_ID, "draft": base_draft}},
    }
    review = {
        "proposal": proposal,
        "capability_coverage": (
            None
            if operation == "deprecate"
            else {
                "present_assets": 1,
                "unobserved_sources": 0,
                "unknown_contracts": 0,
                "inventory_refs": ["inv:1"],
                "likely_redundant": False,
                "incremental_base_revision": PROC_REV_A,
                "omissions": [],
                "equivalent_assets": [{"level": "present"}],
            }
        ),
        "plain_accept_eligible": operation == "deprecate",
        "merge_and_accept_eligible": operation == "merge",
    }
    item = {
        "stable_key": PROPOSAL_REV_ID,
        "object_ref": PROPOSAL_ID,
        "revision_ref": PROPOSAL_REV_ID,
        "object_kind": "revision_proposal_revision",
        "category": "proposal",
        "proposal": {
            "proposal_id": PROPOSAL_ID,
            "current_revision_id": PROPOSAL_REV_ID,
            "target_kind": "procedure",
            "target_id": PROC_ID,
            "base_revision_id": PROC_REV_A,
            "operation": operation,
            "source_cohort_refs": [DIGEST_1, DIGEST_2],
            "eligibility": "manual_required",
            "status": "pending",
            "fingerprint": bytes(range(32)).hex(),
        },
        "proposal_review": review,
        "proposal_base": base_detail,
        "proposal_state": "ready",
    }
    return {
        "kind": "proposal_review",
        "items": [item],
        "frontier": 120,
        "confirmation_digest": DIGEST_HEX,
        "web_accept_available": True,
        "web_disposition_available": True,
        "web_edit_available": True,
        "base_comparison": (
            None
            if operation == "deprecate"
            else {
                "state": "ready",
                "changes": [("标题", "旧排障流程", "合并后排障流程")],
                "usage": {"content_state": "ready", "partial": False, "records": [], "next_cursor": None},
            }
        ),
    }


class _TriggerStubBackend:
    def __init__(self, response=None, error=None):
        self.calls = []
        self.response = response or {
            "status": "queued",
            "queued_job_ids": [JOB_ID],
            "skipped_repositories": 0,
        }
        self.error = error

    async def trigger_deep_dream(self, repository_id=None):
        self.calls.append(repository_id)
        if self.error is not None:
            raise self.error
        return self.response


class DeepDreamUiTests(unittest.TestCase):
    def test_backend_trigger_deep_dream_wire_contract_and_validation(self):
        captured = []
        reply_box = [
            {
                "deep_dream_triggered": {
                    "status": "queued",
                    "queued_job_ids": [JOB_ID],
                    "skipped_repositories": 1,
                }
            }
        ]

        class StubBackend(Backend):
            def __init__(self):
                self.config_hash = CONFIG_HASH

            async def _request(self, read, *, write=False, raw_command=None, request_id=None, **_kwargs):
                captured.append(
                    {"read": read, "write": write, "raw_command": raw_command, "request_id": request_id}
                )
                return reply_box[0]

        backend = StubBackend()
        res_global = asyncio.run(backend.trigger_deep_dream())
        self.assertEqual(
            res_global,
            {"status": "queued", "queued_job_ids": [JOB_ID], "skipped_repositories": 1},
        )
        res_repo = asyncio.run(backend.trigger_deep_dream(REPO_ID))
        self.assertEqual(res_repo["status"], "queued")
        self.assertEqual(
            captured,
            [
                {
                    "read": None,
                    "write": True,
                    "raw_command": {"trigger_deep_dream": {"repository_id": None}},
                    "request_id": None,
                },
                {
                    "read": None,
                    "write": True,
                    "raw_command": {"trigger_deep_dream": {"repository_id": REPO_ID}},
                    "request_id": None,
                },
            ],
        )

        for bad_repo in ("bad", "repo:not-a-uuid", "wt:019d0000-0000-7000-8000-000000000001", "", 123, []):
            with self.assertRaises(BackendError) as ctx:
                asyncio.run(backend.trigger_deep_dream(bad_repo))
            self.assertEqual(ctx.exception.code, "invalid_input")

        for bad_reply in (
            {},
            {"deep_dream_triggered": {"status": "bogus", "queued_job_ids": [], "skipped_repositories": 0}},
            {"deep_dream_triggered": {"status": "queued", "queued_job_ids": ["not-uuid"], "skipped_repositories": 0}},
            {"deep_dream_triggered": {"status": "queued", "queued_job_ids": [], "skipped_repositories": -1}},
        ):
            reply_box[0] = bad_reply
            with self.assertRaises(BackendError) as ctx:
                asyncio.run(backend.trigger_deep_dream())
            self.assertEqual(ctx.exception.code, "invalid_action_response")

    def test_api_trigger_deep_dream_routes_guards_and_error_mapping(self):
        backend = _TriggerStubBackend()
        app = App(backend, "127.0.0.1:8765")

        # Valid specific repository and global (None / omitted) payloads.
        status_repo, resp_repo = asyncio.run(
            _send_http(app, "POST", "/api/trigger-deep-dream", {"repository_id": REPO_ID})
        )
        self.assertEqual(status_repo, 200, resp_repo)
        self.assertEqual(
            resp_repo,
            {"status": "queued", "queued_job_ids": [JOB_ID], "skipped_repositories": 0},
        )

        status_none, resp_none = asyncio.run(
            _send_http(app, "POST", "/api/trigger-deep-dream", {"repository_id": None})
        )
        self.assertEqual(status_none, 200, resp_none)

        status_empty, _ = asyncio.run(_send_http(app, "POST", "/api/trigger-deep-dream", {}))
        self.assertEqual(status_empty, 200)
        self.assertEqual(backend.calls, [REPO_ID, None, None])

        # Invalid repository_id or unexpected fields -> 400.
        for bad_body in (
            {"repository_id": "repo:invalid"},
            {"repository_id": "wt:019d0000-0000-7000-8000-000000000001"},
            {"repository_id": 42},
            {"repository_id": None, "extra": True},
        ):
            code, err = asyncio.run(_send_http(app, "POST", "/api/trigger-deep-dream", bad_body))
            self.assertEqual(code, 400, err)
            self.assertEqual(err, {"error": "invalid_input"})

        # Method, Origin, Web header, CSRF, and session guards.
        code_get, _ = asyncio.run(_send_http(app, "GET", "/api/trigger-deep-dream", None))
        self.assertEqual(code_get, 405)

        code_origin, _ = asyncio.run(
            _send_http(app, "POST", "/api/trigger-deep-dream", {}, origin="http://evil.example")
        )
        self.assertEqual(code_origin, 403)

        code_header, _ = asyncio.run(
            _send_http(app, "POST", "/api/trigger-deep-dream", {}, web_header=None)
        )
        self.assertEqual(code_header, 403)

        code_csrf, _ = asyncio.run(
            _send_http(app, "POST", "/api/trigger-deep-dream", {}, csrf_override="wrong")
        )
        self.assertEqual(code_csrf, 403)

        code_unauth, _ = asyncio.run(
            _send_http(app, "POST", "/api/trigger-deep-dream", {}, authenticated=False)
        )
        self.assertEqual(code_unauth, 401)

        # Safe transport error mapping vs explicit daemon error codes.
        transport_app = App(_TriggerStubBackend(error=BackendError("daemon_unavailable")), "127.0.0.1:8765")
        code_lost, resp_lost = asyncio.run(_send_http(transport_app, "POST", "/api/trigger-deep-dream", {}))
        self.assertEqual(code_lost, 200, resp_lost)
        self.assertEqual(resp_lost, {"status": "unknown", "request_id": None})

        for err_code, http_status in (("maintenance_mode", 503), ("untrusted", 403), ("not_found", 404)):
            err_app = App(_TriggerStubBackend(error=BackendError(err_code)), "127.0.0.1:8765")
            code_err, resp_err = asyncio.run(_send_http(err_app, "POST", "/api/trigger-deep-dream", {}))
            self.assertEqual(code_err, http_status, resp_err)
            self.assertEqual(resp_err, {"error": err_code})

    def test_procedure_deprecate_review_and_preview_without_draft(self):
        app = App(_TriggerStubBackend(), "127.0.0.1:8765")
        payload_value = {
            "operation": "deprecate",
            "reason": "已被新的统一验证流程替代 <script>alert(1)</script>",
        }
        result = _sample_procedure_proposal_result("deprecate", payload_value, review_reason="deep_dream_v1")
        review = result["items"][0]["proposal_review"]
        base = result["items"][0]["proposal_base"]

        # read_base_comparison cleanly returns None when draft is absent.
        self.assertIsNone(asyncio.run(read_base_comparison(None, review, base, 120)))

        # Review card preview renders deprecation reason cleanly instead of falling back to blank.
        preview, scope = memory_preview_body("revision_proposal_revision", review["proposal"], False)
        self.assertIsNone(scope)
        self.assertEqual(preview["title"], "弃用方法提案")
        self.assertIn("已被新的统一验证流程替代", preview["excerpt"])

        presented = present_detail(app.templates, result, "inbox")
        html = presented["html"]
        self.assertIn("<h4>弃用理由</h4>", html)
        self.assertIn("已被新的统一验证流程替代", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("确认弃用此 Procedure", html)
        self.assertIn('data-proposal-accept="deprecate"', html)
        self.assertIn('data-target-kind="procedure"', html)
        self.assertIn("深度整理", html)
        # Must NOT render procedure editor, coverage, or usage when draft is absent.
        self.assertNotIn("data-procedure-edit", html)
        self.assertNotIn("原生能力覆盖", html)
        self.assertNotIn("data-procedure-usage", html)
        # Base revision details opens automatically on deprecation review.
        self.assertIn('<details class="compact-meta" open>', html)
        self.assertIn("原基准修订", html)

    def test_procedure_merge_review_renders_merged_refs_draft_coverage_and_usage(self):
        app = App(_TriggerStubBackend(), "127.0.0.1:8765")
        payload_value = {
            "operation": "merge",
            "draft": _sample_procedure_draft("合并后排障流程"),
            "merged_revision_refs": [PROC_REV_A, PROC_REV_B],
        }
        result = _sample_procedure_proposal_result(
            "merge", payload_value, review_reason="deep_dream_v1:merged duplicate workflows"
        )
        presented = present_detail(app.templates, result, "inbox")
        html = presented["html"]
        self.assertIn("拟合并的精确修订", html)
        self.assertIn(f'data-revision="{PROC_REV_A}"', html)
        self.assertIn(f'data-revision="{PROC_REV_B}"', html)
        self.assertIn('data-kind="procedure_revision"', html)
        self.assertIn("合并后排障流程", html)
        self.assertIn("原生能力覆盖", html)
        self.assertIn("data-procedure-usage", html)
        self.assertIn("确认合并并接受", html)
        self.assertIn('data-proposal-accept="merge"', html)
        self.assertIn("深度整理：merged duplicate workflows", html)
        self.assertIn("适用场景（Description）", html)
        self.assertLess(html.index("适用场景（Description）"), html.index("<h3>步骤</h3>"))
        self.assertLess(html.index("适用阶段"), html.index("<h3>步骤</h3>"))
        self.assertIn("技术参数与 IR（高级）", html)

    def test_jobs_automatic_acceptance_labels_and_review_toolbar_ui(self):
        app = App(_TriggerStubBackend(), "127.0.0.1:8765")

        # Jobs list & job detail labels for deep_dream_v1 and procedure_distillation_v1.
        jobs = [
            {
                "job_id": JOB_ID,
                "kind": "deep_dream_v1",
                "state": "succeeded",
                "target_revision": REPO_ID,
                "attempt": 1,
                "terminal": {"reason": "completed", "result_ref": None},
                "model_id": "test-model",
                "backoff_until_us": None,
                "target_watermark": 42,
                "target_generation": 1,
                "lease_until_us": None,
                "algorithm_revision": 1,
            },
            {
                "job_id": "019d0000-0000-7000-8000-0000000000ab",
                "kind": "procedure_distillation_v1",
                "state": "queued",
                "target_revision": REPO_ID,
                "attempt": 0,
                "terminal": None,
                "backoff_until_us": None,
            },
        ]
        jobs_html = app.templates.get_template("jobs.html").render(jobs=jobs)
        self.assertIn(">深度整理</span>", jobs_html)
        self.assertIn(">方法提炼</span>", jobs_html)

        job_detail_html = app.templates.get_template("job_detail.html").render(job=jobs[0], result=None)
        self.assertIn("<h2>深度整理</h2>", job_detail_html)

        # Proposal history / Automatic acceptance rendering for DeepDreamDescriptive & deep_dream_merged.
        history_proposal = {
            "proposal_id": PROPOSAL_ID,
            "proposal_revision_id": PROPOSAL_REV_ID,
            "parent_proposal_revision_id": "019d0000-0000-7000-8000-000000000009",
            "target_kind": "atom",
            "base_revision_id": None,
            "operation": "create",
            "status": "accepted",
            "review_reason": "deep_dream_merged",
            "source_cohort_refs": [DIGEST_1, DIGEST_2],
            "evidence_refs": [DIGEST_1, DIGEST_2],
            "waiting_on": [],
            "payload": {
                "kind": "atom",
                "value": {
                    "operation": "create",
                    "draft": {
                        "kind": "claim",
                        "epistemic_status": "unverified",
                        "scope": {"kind": "repository", "repository_instance_id": REPO_ID},
                        "applicability_expr": {"kind": "always"},
                        "validity_interval": {"valid_from_us": 1_700_000_000_000_000, "valid_until_us": None},
                        "provenance": ["agent_inferred"],
                        "source_observation_refs": [],
                        "evidence_refs": [DIGEST_1, DIGEST_2],
                        "supersedes_revision_refs": [],
                        "supports_revision_refs": [],
                        "contradicts_revision_refs": [],
                        "value": {
                            "text": "该仓库所有 Python 测试都在 Conda test 环境运行。",
                            "subject": "WebUI 测试环境",
                            "predicate": "运行于",
                            "object": "Conda test",
                            "qualifiers": [],
                            "critical_revision_refs": [],
                        },
                    },
                },
            },
            "acceptance": {
                "reviewer_identity": f"deep_dream_v1:{JOB_ID}",
                "acceptance_event_ref": JOB_ID,
                "reviewed_proposal_revision_id": "019d0000-0000-7000-8000-000000000009",
                "reviewed_fingerprint": list(range(32)),
                "accepted_target": {
                    "kind": "atom",
                    "atom_id": ATOM_ID,
                    "atom_revision_id": ATOM_REV_ID,
                    "structure_hash": list(range(32)),
                },
                "authority_basis": {
                    "kind": "deep_dream_descriptive",
                    "job_id": JOB_ID,
                    "corroborating_refs": [DIGEST_1, DIGEST_2],
                },
                "accepted_at_us": 1_700_000_000_000_000,
            },
        }
        history_html = app.templates.get_template("proposal_history.html").render(proposal=history_proposal)
        self.assertIn("data-deep-dream-automatic-audit", history_html)
        self.assertIn("深度整理自动接受", history_html)
        self.assertIn("深度整理已合并", history_html)
        self.assertIn(JOB_ID, history_html)
        self.assertIn(DIGEST_1, history_html)
        self.assertIn(DIGEST_2, history_html)

        # Index page includes the Review toolbar Deep Dream button + status element, CSP clean.
        index_html = (
            Path(__file__).resolve().parents[1] / "src/evertrace_web/templates/index.html"
        ).read_text(encoding="utf-8")
        self.assertIn('id="deep-dream-trigger"', index_html)
        self.assertIn(">深度整理</button>", index_html)
        self.assertIn('id="deep-dream-status"', index_html)
        self.assertIn('role="status"', index_html)
        self.assertIsNone(re.search(r"<[^>]*\son[a-z]+\s*=", index_html, re.IGNORECASE))

    def test_atom_review_shows_repo_name_source_digests_and_collapses_technical_ir(self):
        app = App(_TriggerStubBackend(), "127.0.0.1:8765")
        draft = {
            "kind": "fact",
            "epistemic_status": "unverified",
            "value": {
                "subject": "EverTrace 后台调度器配置重载",
                "text": "在 EverTrace 中修改 config.toml 淘汰旧任务时，必须重启服务执行一次 tick。",
                "predicate": "需重启执行 tick 才淘汰旧任务",
                "object": "旧计划任务",
                "qualifiers": [{"name": "适用场景", "value": "修改 config.toml 清理旧退避任务"}],
                "critical_revision_refs": [],
            },
            "scope": {"kind": "repository", "repository_instance_id": REPO_ID},
            "applicability_expr": {
                "kind": "constraint",
                "expr": {"op": "eq", "field": "phase_kind", "value": {"kind": "text", "value": "verify"}},
            },
            "validity_interval": {"valid_from_us": 1_700_000_000_000_000, "valid_until_us": None},
            "provenance": ["llm_derived"],
            "source_observation_refs": [],
            "evidence_refs": ["obs:0001"],
            "supersedes_revision_refs": [],
            "supports_revision_refs": [],
            "contradicts_revision_refs": [],
        }
        proposal = {
            "proposal_id": PROPOSAL_ID,
            "proposal_revision_id": PROPOSAL_REV_ID,
            "target_kind": "atom",
            "target_id": None,
            "base_revision_id": None,
            "operation": "create",
            "payload": {"kind": "atom", "value": {"operation": "create", "draft": draft}},
            "evidence_refs": [DIGEST_1],
            "source_cohort_refs": ["obs:0001"],
            "eligibility": "manual_required",
            "status": "pending",
            "fingerprint": list(range(32)),
            "review_reason": None,
            "waiting_on": [],
        }
        result = {
            "kind": "proposal_review",
            "frontier": 120,
            "stable_key": PROPOSAL_ID,
            "items": [{
                "stable_key": PROPOSAL_ID,
                "object_ref": PROPOSAL_ID,
                "revision_ref": PROPOSAL_REV_ID,
                "object_kind": "revision_proposal_revision",
                "category": "proposal",
                "proposal": {**proposal, "current_revision_id": PROPOSAL_REV_ID, "fingerprint": "00" * 32},
                "proposal_review": {
                    "proposal": proposal,
                    "plain_accept_eligible": True,
                    "merge_and_accept_eligible": False,
                },
                "proposal_base": None,
                "proposal_state": "ready",
            }],
            "confirmation_digest": DIGEST_HEX,
            "web_accept_available": True,
            "web_disposition_available": True,
            "scope_display": "仓库：EverTrace",
            "source_digests": [{"digest_id": DIGEST_1, "episode_label": "修复 LLM 预算核算", "created_at_us": 1_700_000_000_000_000}],
        }
        html = present_detail(app.templates, result, "inbox")["html"]
        self.assertIn("仓库：EverTrace", html)
        self.assertIn("阶段：验证", html)
        self.assertIn("适用场景", html)
        self.assertIn("修复 LLM 预算核算", html)
        self.assertIn("结构化字段与技术详情（高级）", html)
        # Technical details stay collapsed by default for repository-scoped pending proposals.
        self.assertNotIn('<details class="compact-meta" open>\n    <summary>结构化字段与技术详情（高级）</summary>', html)

        # Verify _resolve_scope_display queries root scopes with parent=None (not invalid global parent).
        from evertrace_web.server import _resolve_scope_display

        class _ScopeStubBackend:
            async def read_batch(self, items, expected, identity):
                assert items[0]["query"] == {"parent": None, "name": ""}
                return {
                    "kind": "batch",
                    "page": {
                        "state": {"frontier": 120, "data_identity": DATA_IDENTITY},
                        "items": [{
                            "kind": "scopes",
                            "page": {
                                "query": {"parent": None, "name": ""},
                                "records": [{
                                    "stable_key": REPO_ID,
                                    "selection": {"kind": "repository", "repository_id": REPO_ID},
                                    "path_hint": "/home/xu/project/harness/EverTrace",
                                    "branch_hint": None,
                                    "lifecycle": "active",
                                    "has_children": False,
                                    "repository_user_disabled": False,
                                    "repository_trust_revoked": False,
                                }],
                                "parent_available": True,
                                "names_complete": True,
                                "next": None,
                                "matching_count": 1,
                            },
                        }],
                    },
                }

        resolved = asyncio.run(_resolve_scope_display(_ScopeStubBackend(), draft["scope"], 120))
        self.assertEqual(resolved, "仓库：EverTrace")

    def test_proposal_creation_renders_procedure_seed_option_and_validates_payload(self):
        from evertrace_web.server import proposal_procedure_seed

        app = App(_TriggerStubBackend(), "127.0.0.1:8765")
        repo_html = app.templates.get_template("proposal_creation.html").render(
            scope={"kind": "repository", "repository_instance_id": REPO_ID},
            reference=REPO_ID,
            frontier="42",
            request_id=JOB_ID,
        )
        self.assertIn('value="procedure_seed"', repo_html)
        self.assertIn('data-seed-preset="build"', repo_html)
        self.assertIn("适用场景（Description）", repo_html)

        seed = proposal_procedure_seed(
            REPO_ID,
            {
                "kind": "workflow",
                "title": "本地发布流程",
                "description": "发布本地二进制时启用，不用于仅跑单测。",
                "excludes": ["仅跑单测", "  "],
            },
        )
        self.assertEqual(
            list(seed.keys()),
            ["repository_instance_id", "kind", "title", "description", "stage", "goals", "excludes", "stages"],
        )
        self.assertEqual(seed["excludes"], ["仅跑单测"])


if __name__ == "__main__":
    unittest.main()
