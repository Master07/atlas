from __future__ import annotations

import contextlib
import dataclasses
import http.server
import json
import os
import threading
import time
import tomllib
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from atlas.approvals import ApprovalStore
from atlas.broker.broker import BrokerError, EmployeeBrokerContext, OwnerKeyBroker
from atlas.broker.leases import InMemoryKekStore, LeaseStore, UrllibRevocationHttpClient
from atlas.broker.task_starts import TaskStartsStore
from atlas.config import Settings
from atlas.connectors.base import OutboundPayloadBlocked, scan_outbound_payload
from atlas.connectors.github.client import GitHubConnector, OperationLedgerStore, compute_operation_id
from atlas.connectors.github.intake import (
    GitHubRateLimitError,
    GitHubVerifiedIntake,
    HttpGitHubIntakeClient,
    IntakeCursorStore,
    _extract_editor_ids,
)
from atlas.connectors.github.provisioning import verify_github_provisioning
from atlas.employees.cli_ops import _employee_paths, emp_hire
from atlas.employees.daily_summary import (
    EmployeeDailySummary,
    build_employee_daily_summary,
    render_daily_summary_text,
)
from atlas.employees.hire import HireSpec, ModelPriceSpec, load_and_verify_hire
from atlas.employees.registry import EmployeeSuspensionStore
from atlas.employees.scope import ScopeDeniedError, enforce_connector_scope
from atlas.employees.signing import DecisionVerifier, InMemoryKeyStore, generate_owner_ed25519_key
from atlas.employees.tripwire import clear_tripwire_append_flag
from atlas.tools.github_connector import create_github_tool_specs


def _gen_rsa_pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _make_hire_spec(
    *,
    targets: tuple[str, ...] = ("acme/app",),
    listed_people: tuple[int, ...] = (1001, 1002),
) -> HireSpec:
    ts = int(time.time())
    return HireSpec(
        employee="juno",
        employee_id="emp_juno_001",
        role="swe",
        client="acme",
        owner="alice",
        listed_people=listed_people,
        targets=targets,
        model="claude-sonnet-4-6",
        model_price_usd=ModelPriceSpec(
            input=Decimal("3.0"),
            cached_input=Decimal("0.3"),
            output=Decimal("15.0"),
        ),
        monthly_budget_usd=Decimal("40.00"),
        tool_allowlist=("fs_read", "gh_read_issue", "gh_push_branch"),
        config_sha256="a" * 64,
        role_pack_sha256="b" * 64,
        issued_at=ts,
        valid_until=ts + 86400 * 30,
        probation_stage="probation",
    )


@contextlib.contextmanager
def _fake_http_server(
    routes_fn: Any,
) -> Iterator[str]:
    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

        def do_DELETE(self) -> None:  # noqa: N802
            self._handle("DELETE")

        def _handle(self, method: str) -> None:
            parsed = urlparse(self.path)
            content_len = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(content_len) if content_len > 0 else b""
            body = json.loads(raw_body.decode("utf-8")) if raw_body else None
            status, resp_body, headers = routes_fn(method, parsed.path, parse_qs(parsed.query), body, dict(self.headers))
            encoded = b"" if resp_body is None else json.dumps(resp_body).encode("utf-8")
            self.send_response(status)
            if resp_body is not None:
                self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            if encoded:
                self.wfile.write(encoded)

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield f"http://{host}:{port}"
    finally:
        server.shutdown()
        server.server_close()


def _setup_broker(tmp_path: Path, *, api_base: str, github_actor_id: int | None = None) -> dict[str, Any]:
    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    kek = InMemoryKekStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")

    emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001, 1002),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 60,
    )
    paths = _employee_paths(base_dir, "juno")
    clear_tripwire_append_flag(paths["events_jsonl"])

    verified = load_and_verify_hire(
        control_dir=paths["control_dir"],
        owner_keys_path=paths["trust_keys"],
        decisions_path=paths["decisions"],
        hire_json_path=paths["hire_json"],
        config_path=paths["config_toml"],
        now=now,
    )
    hire_spec = verified.spec
    owner_ctrl = paths["owner_control"]
    (owner_ctrl / "git-mirrors" / "juno" / "acme" / "app").mkdir(parents=True, exist_ok=True)

    susp_store = EmployeeSuspensionStore(
        owner_suspensions_dir=paths["owner_suspensions"],
        owner_keys_path=paths["trust_keys"],
        key_store=ks,
        key_id=pub.key_id,
    )
    task_starts = TaskStartsStore(owner_ctrl / "task-starts.db")
    lease_store = LeaseStore(owner_ctrl, kek)
    broker = OwnerKeyBroker(
        control_dir=owner_ctrl,
        task_starts=task_starts,
        lease_store=lease_store,
        verifier=DecisionVerifier(paths["trust_keys"]),
        suspension_store=susp_store,
    )
    ctx_kwargs: dict[str, Any] = {
        "employee": "juno",
        "employee_id": hire_spec.employee_id,
        "employee_dir": paths["emp_root"],
        "decisions_path": paths["decisions"],
        "suspension_path": paths["suspension"],
        "settings": Settings(**tomllib.loads(paths["config_toml"].read_text(encoding="utf-8"))),
        "provider_client_factory": lambda _m, _g, _ev: (None, None),
        "canary_values": ("secret_canary_value_42",),
        "git_mirror_dir": owner_ctrl / "git-mirrors" / "juno",
        "github_app_id": "12345",
        "github_installation_id": "999",
        "github_private_key_pem": _gen_rsa_pem(),
        "github_api_base": api_base,
        "revocation_client": UrllibRevocationHttpClient(api_base),
        "owner_uid": os.geteuid(),
        "owner_arm_state_path": owner_ctrl / "arm-state" / f"{hire_spec.employee_id}.json",
    }
    if github_actor_id is not None:
        ctx_kwargs["github_actor_id"] = github_actor_id
    ctx = EmployeeBrokerContext(**ctx_kwargs)
    broker.register_employee(ctx)
    lifecycle_gen = broker.current_lifecycle_gen(hire_spec.employee_id)
    task_starts.approve_task(
        task_id="task_42",
        employee_id=hire_spec.employee_id,
        session_id="sess_42",
        lifecycle_gen=lifecycle_gen,
        repos=("acme/app",),
        allowed_actions=(
            "github_read",
            "github_comment",
            "github_pr",
            "github_pr_reply",
            "github_request_review",
            "git_push",
        ),
    )
    return {
        "broker": broker,
        "hire_spec": hire_spec,
        "lifecycle_gen": lifecycle_gen,
        "paths": paths,
        "work_dir": paths["work_dir"],
    }


def test_broker_request_review_blocks_spoofed_login_mismatched_with_listed_id(tmp_path: Path) -> None:
    review_posts: list[Any] = []
    revoked_tokens: set[str] = set()

    def _route(method: str, path: str, _qs: dict[str, Any], body: Any, hdrs: dict[str, str]) -> tuple[int, Any, dict[str, str]]:
        auth = hdrs.get("Authorization") or hdrs.get("authorization") or ""
        tok = auth.split(" ", 1)[1].strip() if " " in auth else ""
        if method == "POST" and path.endswith("/access_tokens"):
            return 201, {"token": "ghs_tok_1", "expires_at": "2099-01-01T00:00:00Z"}, {}
        if method == "DELETE" and path == "/installation/token":
            revoked_tokens.add(tok)
            return 204, None, {}
        if method == "GET" and path == "/installation/repositories":
            if tok in revoked_tokens:
                return 401, {"message": "Bad credentials"}, {}
            return 200, {"repositories": [{"full_name": "acme/app"}]}, {}
        if method == "GET" and path == "/repos/acme/app/pulls/50":
            return 200, {"number": 50, "state": "open", "draft": False, "user": {"id": 777001}, "head": {"ref": "atlas/juno/12-fix"}}, {}
        if method == "GET" and path == "/user/1001":
            return 200, {"id": 1001, "login": "alice-lead"}, {}
        if method == "GET" and path == "/users/bob-attacker":
            return 200, {"id": 9999, "login": "bob-attacker"}, {}
        if method == "POST" and path == "/repos/acme/app/pulls/50/requested_reviewers":
            review_posts.append(body)
            return 201, {"requested_reviewers": body.get("reviewers", [])}, {}
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        fx = _setup_broker(tmp_path, api_base=api_base, github_actor_id=777001)
        broker: OwnerKeyBroker = fx["broker"]
        with pytest.raises(BrokerError) as exc_info:
            broker.connector_call(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                connector="github",
                action="github_request_review",
                repo="acme/app",
                payload={
                    "pr_number": 50,
                    "reviewer_ids": [1001],
                    "reviewers": ["bob-attacker"],
                },
            )
        assert exc_info.value.code == "scope_denied"
        assert review_posts == []


def test_broker_pr_reply_uses_owner_configured_actor_id_and_rejects_spoofed_payload_id(tmp_path: Path) -> None:
    revoked_tokens: set[str] = set()
    mint_counter = [0]

    def _route(method: str, path: str, _qs: dict[str, Any], body: Any, hdrs: dict[str, str]) -> tuple[int, Any, dict[str, str]]:
        auth = hdrs.get("Authorization") or hdrs.get("authorization") or ""
        tok = auth.split(" ", 1)[1].strip() if " " in auth else ""
        if method == "POST" and path.endswith("/access_tokens"):
            mint_counter[0] += 1
            return 201, {"token": f"ghs_tok_{mint_counter[0]}", "expires_at": "2099-01-01T00:00:00Z"}, {}
        if method == "DELETE" and path == "/installation/token":
            revoked_tokens.add(tok)
            return 204, None, {}
        if method == "GET" and path == "/installation/repositories":
            if tok in revoked_tokens:
                return 401, {"message": "Bad credentials"}, {}
            return 200, {"repositories": [{"full_name": "acme/app"}]}, {}
        if method == "GET" and path == "/repos/acme/app/pulls/50":
            return 200, {"number": 50, "state": "open", "draft": True, "user": {"id": 888888}, "head": {"ref": "atlas/juno/12-fix"}}, {}
        if method == "GET" and path == "/repos/acme/app/pulls/51":
            return 200, {"number": 51, "state": "open", "draft": True, "user": {"id": 777001}, "head": {"ref": "feature/hijack"}}, {}
        if method == "GET" and path == "/repos/acme/app/pulls/52":
            return 200, {"number": 52, "state": "open", "draft": True, "user": {"id": 777001}, "head": {"ref": "atlas/juno/12-fix"}}, {}
        if method == "POST" and path == "/repos/acme/app/issues/52/comments":
            return 201, {"id": 901, "body": body["body"]}, {}
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        fx = _setup_broker(tmp_path, api_base=api_base, github_actor_id=777001)
        broker: OwnerKeyBroker = fx["broker"]

        # Spoofed payload employee_actor_id matching PR #50's author (888888 != owner-configured 777001) must fail
        with pytest.raises(BrokerError) as exc1:
            broker.connector_call(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                connector="github",
                action="github_pr_reply",
                repo="acme/app",
                payload={
                    "pr_number": 50,
                    "body": "Acknowledged",
                    "employee_actor_id": 888888,
                },
            )
        assert exc1.value.code == "scope_denied"

        # PR #51 authored by 777001 but on non-employee head branch must fail
        with pytest.raises(BrokerError) as exc2:
            broker.connector_call(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                connector="github",
                action="github_pr_reply",
                repo="acme/app",
                payload={
                    "pr_number": 51,
                    "body": "Acknowledged",
                },
            )
        assert exc2.value.code == "scope_denied"

        # PR #52 authored by owner-configured 777001 and on atlas/juno/... succeeds without caller actor id
        reply = broker.connector_call(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            connector="github",
            action="github_pr_reply",
            repo="acme/app",
            payload={
                "pr_number": 52,
                "body": "Acknowledged",
            },
        )
        assert int(reply.payload["id"]) == 901


def test_intake_fails_closed_on_null_graphql_nodes_handles_403_ratelimit_reset_and_unlabeled_issue(
    tmp_path: Path,
) -> None:
    assert _extract_editor_ids({"nodes": None, "pageInfo": {"hasNextPage": False}}) == (False, ())

    reset_at = int(time.time()) + 125

    def _route(method: str, path: str, _qs: dict[str, Any], _body: Any, _hdrs: dict[str, str]) -> tuple[int, Any, dict[str, str]]:
        if method == "GET" and path == "/repos/acme/app/issues":
            if _route.mode == "ratelimit":
                return (
                    403,
                    {"message": "API rate limit exceeded"},
                    {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(reset_at)},
                )
            return (
                200,
                [
                    {
                        "id": 9030,
                        "number": 30,
                        "title": "Previously labeled issue now unlabeled",
                        "body": "Safe text",
                        "user": {"id": 1001, "login": "alice"},
                        "updated_at": "2026-12-06T02:00:00Z",
                        "labels": [],
                    },
                    {
                        "id": 9031,
                        "number": 31,
                        "title": "Stale label list but latest event unlabeled",
                        "body": "Safe text",
                        "user": {"id": 1001, "login": "alice"},
                        "updated_at": "2026-12-06T02:00:00Z",
                        "labels": [{"name": "atlas-juno"}],
                    },
                ],
                {},
            )
        if method == "GET" and path == "/repos/acme/app/issues/30/events":
            return (
                200,
                [
                    {
                        "id": "e1",
                        "event": "labeled",
                        "label": {"name": "atlas-juno"},
                        "actor": {"id": 1002, "login": "bob"},
                        "created_at": "2026-12-06T01:00:00Z",
                    },
                    {
                        "id": "e2",
                        "event": "unlabeled",
                        "label": {"name": "atlas-juno"},
                        "actor": {"id": 1002, "login": "bob"},
                        "created_at": "2026-12-06T01:30:00Z",
                    },
                ],
                {},
            )
        if method == "GET" and path == "/repos/acme/app/issues/31/events":
            return (
                200,
                [
                    {
                        "id": "e3",
                        "event": "labeled",
                        "label": {"name": "atlas-juno"},
                        "actor": {"id": 1002, "login": "bob"},
                        "created_at": "2026-12-06T01:00:00Z",
                    },
                    {
                        "id": "e4",
                        "event": "unlabeled",
                        "label": {"name": "atlas-juno"},
                        "actor": {"id": 1002, "login": "bob"},
                        "created_at": "2026-12-06T01:45:00Z",
                    },
                ],
                {},
            )
        if method == "POST" and path == "/graphql":
            return (
                200,
                {
                    "data": {
                        "repository": {
                            "issue": {
                                "title": "Issue title",
                                "body": "Safe text",
                                "updatedAt": "2026-12-06T02:00:00Z",
                                "author": {"databaseId": 1001},
                                "userContentEdits": {"nodes": [], "pageInfo": {"hasNextPage": False}},
                                "comments": {"nodes": []},
                            }
                        }
                    }
                },
                {},
            )
        if method == "GET" and path.endswith("/comments"):
            return 200, [], {}
        return 404, {"message": "Not Found"}, {}

    _route.mode = "ratelimit"  # type: ignore[attr-defined]
    hire = _make_hire_spec(targets=("acme/app",), listed_people=(1001, 1002))

    with _fake_http_server(_route) as api_base:
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")
        with pytest.raises(GitHubRateLimitError) as exc_info:
            client.get_json("/repos/acme/app/issues", repo_hint="acme/app")
        assert 100 <= exc_info.value.retry_after <= 130

        _route.mode = "unlabeled"  # type: ignore[attr-defined]
        intake = GitHubVerifiedIntake(
            hire_spec=hire,
            client=client,
            cursor_store=IntakeCursorStore(tmp_path / "cursor.json"),
        )
        assert intake.poll_repo("acme/app", now=1000) == []


def test_reply_pr_comment_and_open_draft_pr_reconcile_on_retry_and_tools_are_wired(tmp_path: Path) -> None:
    hire = _make_hire_spec()
    with pytest.raises(ScopeDeniedError):
        enforce_connector_scope(
            hire_spec=hire,
            action="github_pr",
            target_repo="acme/app",
            branch="wrong/12-fix",
            expected_issue_number=12,
        )
    with pytest.raises(ScopeDeniedError):
        enforce_connector_scope(
            hire_spec=hire,
            action="git_push",
            target_repo="acme/app",
            branch="atlas/juno/12-fix",
            expected_issue_number=0,
        )

    class _FakeRetryBroker:
        def __init__(self) -> None:
            self.pr_posts = 0
            self.reply_posts = 0
            self.fail_next_pr = True
            self.fail_next_reply = True
            self.prs_by_head: dict[str, list[dict[str, Any]]] = {}
            self.pr_comments: list[dict[str, Any]] = []

        def connector_call(
            self,
            *,
            task_id: str,
            session_id: str,
            lifecycle_gen: int,
            connector: str,
            action: str,
            repo: str,
            payload: dict[str, Any],
        ) -> Any:
            class _Reply:
                def __init__(self, p: Any) -> None:
                    self.payload = p
                    self.lease_id = "lease_test"
                    self.verified_401 = True

            if action == "github_pr":
                self.pr_posts += 1
                created = {
                    "number": 50,
                    "html_url": "https://github.com/acme/app/pull/50",
                    "draft": True,
                    "head": {"ref": payload["head"]},
                    "base": {"ref": payload["base"]},
                    "body": payload["body"],
                }
                self.prs_by_head.setdefault(payload["head"], []).append(created)
                if self.fail_next_pr:
                    self.fail_next_pr = False
                    raise RuntimeError("transient connection drop after PR creation")
                return _Reply(created)

            if action == "github_pr_reply":
                self.reply_posts += 1
                created_c = {"id": 901, "body": payload["body"]}
                self.pr_comments.append(created_c)
                if self.fail_next_reply:
                    self.fail_next_reply = False
                    raise RuntimeError("transient connection drop after reply")
                return _Reply(created_c)

            if action == "github_read":
                if payload.get("pulls_head"):
                    return _Reply({"items": self.prs_by_head.get(str(payload["pulls_head"]), [])})
                if payload.get("comments"):
                    return _Reply({"items": self.pr_comments})
                return _Reply({"items": []})
            raise AssertionError(f"Unexpected action {action}")

    mirror_link = tmp_path / "mirror_symlink"
    real_target = tmp_path / "real_mirror"
    real_target.mkdir()
    os.symlink(real_target, mirror_link)

    broker = _FakeRetryBroker()
    ledger = OperationLedgerStore(tmp_path / "op-ledger.json")
    connector = GitHubConnector(
        hire_spec=hire,
        broker=broker,
        op_ledger=ledger,
    )

    with pytest.raises((ScopeDeniedError, ValueError)):
        connector.clone_repo_for_task(
            repo="acme/app",
            source_mirror_dir=mirror_link,
            task_dir=tmp_path / "dest",
        )

    # First open_draft_pr fails after server created PR; retry must reconcile without a 2nd POST
    with pytest.raises(RuntimeError):
        connector.open_draft_pr(
            task_id="task_1",
            session_id="sess_1",
            lifecycle_gen=1,
            repo="acme/app",
            issue_number=12,
            head="atlas/juno/12-fix",
            base="main",
            title="Draft fix",
            body="Summary",
        )
    pr = connector.open_draft_pr(
        task_id="task_1",
        session_id="sess_1",
        lifecycle_gen=1,
        repo="acme/app",
        issue_number=12,
        head="atlas/juno/12-fix",
        base="main",
        title="Draft fix",
        body="Summary",
    )
    assert pr.data["number"] == 50
    assert broker.pr_posts == 1

    # First reply_pr_comment fails after server created reply; retry must reconcile without a 2nd POST
    with pytest.raises(RuntimeError):
        connector.reply_pr_comment(
            task_id="task_1",
            session_id="sess_1",
            lifecycle_gen=1,
            repo="acme/app",
            pr_number=50,
            body="Done!",
            employee_actor_id=777001,
            pr_author_id=777001,
            pr_is_draft=True,
        )
    rep = connector.reply_pr_comment(
        task_id="task_1",
        session_id="sess_1",
        lifecycle_gen=1,
        repo="acme/app",
        pr_number=50,
        body="Done!",
        employee_actor_id=777001,
        pr_author_id=777001,
        pr_is_draft=True,
    )
    assert rep.data["id"] == 901
    assert broker.reply_posts == 1

    tools = {
        t.name: t
        for t in create_github_tool_specs(connector, task_id="task_1", session_id="sess_1", lifecycle_gen=1)
    }
    res_json = tools["gh_reply_pr_comment"].func(repo="acme/app", pr_number=50, body="Done!")
    assert "901" in str(res_json)
    assert "Use GitHubConnector.reply_pr_comment" not in str(res_json)
    with pytest.raises((ScopeDeniedError, ValueError)):
        tools["gh_clone_repo"].func(repo="acme/app")


def test_daily_summary_isolates_approvals_per_employee_and_sanitizes_trigger(tmp_path: Path) -> None:
    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")

    emp_hire(
        employee="juno",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 3600,
    )
    emp_hire(
        employee="hera",
        client="acme",
        role="swe",
        listed_people=(1001,),
        targets=("acme/other",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 3600,
    )
    juno_paths = _employee_paths(base_dir, "juno")
    hera_paths = _employee_paths(base_dir, "hera")
    clear_tripwire_append_flag(juno_paths["events_jsonl"])
    clear_tripwire_append_flag(hera_paths["events_jsonl"])

    juno_id = json.loads(juno_paths["hire_json"].read_text(encoding="utf-8"))["employee_id"]
    hera_id = json.loads(hera_paths["hire_json"].read_text(encoding="utf-8"))["employee_id"]

    task_starts = TaskStartsStore(juno_paths["owner_control"] / "task-starts.db")
    task_starts.approve_task(
        task_id="task_j1",
        employee_id=juno_id,
        session_id="sess_j1",
        lifecycle_gen=1,
        repos=("acme/app",),
        allowed_actions=("github_read",),
    )
    task_starts.approve_task(
        task_id="task_h1",
        employee_id=hera_id,
        session_id="sess_h1",
        lifecycle_gen=1,
        repos=("acme/other",),
        allowed_actions=("github_read",),
    )

    app_store = ApprovalStore(db_path=juno_paths["owner_control"] / "approvals.db")
    a_j1 = app_store.create_pending(surface="web", tool="gh_push_branch", args={}, question="Push?", session_id="sess_j1", live=True)
    app_store.resolve(a_j1, "allow", decided_by="alice")
    a_h1 = app_store.create_pending(surface="web", tool="gh_push_branch", args={}, question="Push?", session_id="sess_h1", live=True)
    app_store.resolve(a_h1, "deny", decided_by="alice")
    app_store.create_pending(surface="web", tool="gh_open_draft_pr", args={}, question="PR?", session_id="sess_h1", live=True)

    summary = build_employee_daily_summary(employee="juno", base_dir=base_dir, hours=24, now=int(time.time()) + 5)
    assert summary.approvals_allowed == 1
    assert summary.approvals_denied == 0
    assert summary.approvals_pending == 0

    evil_summary = dataclasses.replace(
        summary,
        suspended=True,
        suspension_trigger="canary\nFAKE_INJECTED_LINE",
    )
    rendered = render_daily_summary_text(evil_summary)
    assert "FAKE_INJECTED_LINE" not in rendered


def test_outbound_scanner_blocks_pem_private_key_and_bearer_header_but_allows_commit_sha() -> None:
    with pytest.raises(OutboundPayloadBlocked):
        scan_outbound_payload({"body": "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJ\n-----END RSA PRIVATE KEY-----"})
    with pytest.raises(OutboundPayloadBlocked):
        scan_outbound_payload({"headers": "Authorization: Bearer super_secret_token_abc12345"})
    # Must NOT false-positive on standard 40-char git commit SHAs
    scan_outbound_payload({"body": "Rebased cleanly onto commit 0123456789abcdef0123456789abcdef01234567."})


def test_provisioning_handles_master_default_branch_without_main_branch() -> None:
    hire = _make_hire_spec(targets=("acme/legacy",))

    def _route(method: str, path: str, _qs: dict[str, Any], _body: Any, _hdrs: dict[str, str]) -> tuple[int, Any, dict[str, str]]:
        if method == "GET" and path == "/app":
            return 200, {"id": 123, "permissions": {"contents": "write", "issues": "write", "pull_requests": "write", "metadata": "read"}}, {}
        if method == "GET" and path == "/installation/repositories":
            return 200, {"repositories": [{"full_name": "acme/legacy"}]}, {}
        if method == "GET" and path == "/repos/acme/legacy":
            return 200, {"full_name": "acme/legacy", "default_branch": "master"}, {}
        if method == "GET" and path == "/repos/acme/legacy/rulesets":
            return (
                200,
                [
                    {
                        "id": 701,
                        "target": "branch",
                        "enforcement": "active",
                        "conditions": {"ref_name": {"include": ["refs/heads/atlas/juno/**"], "exclude": []}},
                        "rules": [{"type": "creation"}, {"type": "update"}, {"type": "non_fast_forward"}],
                        "bypass_actors": [{"actor_type": "Integration", "actor_id": 123, "bypass_mode": "always"}],
                    }
                ],
                {},
            )
        if method == "GET" and path == "/repos/acme/legacy/branches/master/protection":
            return (
                200,
                {
                    "required_pull_request_reviews": {"required_approving_review_count": 1},
                    "allow_force_pushes": {"enabled": False},
                },
                {},
            )
        if method == "GET" and path == "/repos/acme/legacy/branches/main":
            return 404, {"message": "Branch not found"}, {}
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")
        res = verify_github_provisioning(hire_spec=hire, client=client)
        assert res["ok"] is True
        assert res["verified_branches"]["acme/legacy"] == ["master"]
