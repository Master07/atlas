from __future__ import annotations

import contextlib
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

from atlas.broker.broker import BrokerError, EmployeeBrokerContext, OwnerKeyBroker
from atlas.broker.leases import InMemoryKekStore, LeaseStore, UrllibRevocationHttpClient
from atlas.broker.task_starts import TaskStartsStore
from atlas.config import Settings
from atlas.connectors.github.client import GitHubConnector, OperationLedgerStore
from atlas.connectors.github.intake import (
    GitHubVerifiedIntake,
    HttpGitHubIntakeClient,
    IntakeCursorStore,
)
from atlas.connectors.github.provisioning import verify_github_provisioning
from atlas.employees.cli_ops import _employee_paths, emp_hire
from atlas.employees.hire import HireSpec, ModelPriceSpec, load_and_verify_hire
from atlas.employees.registry import EmployeeSuspensionStore
from atlas.employees.signing import DecisionVerifier, InMemoryKeyStore, generate_owner_ed25519_key
from atlas.employees.tripwire import clear_tripwire_append_flag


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
        tool_allowlist=("fs_read", "gh_read_issue", "gh_read_pr_comments", "gh_open_draft_pr"),
        config_sha256="a" * 64,
        role_pack_sha256="b" * 64,
        issued_at=ts,
        valid_until=ts + 86400 * 30,
        probation_stage="probation",
    )


@contextlib.contextmanager
def _fake_http_server(routes_fn: Any) -> Iterator[str]:
    base_holder: list[str] = [""]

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
            status, resp_body, headers = routes_fn(
                method,
                parsed.path,
                parse_qs(parsed.query),
                body,
                dict(self.headers),
                base_holder[0],
            )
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
        base_holder[0] = f"http://{host}:{port}"
        yield base_holder[0]
    finally:
        server.shutdown()
        server.server_close()


def _setup_broker(tmp_path: Path, *, api_base: str) -> dict[str, Any]:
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
    ctx = EmployeeBrokerContext(
        employee="juno",
        employee_id=hire_spec.employee_id,
        employee_dir=paths["emp_root"],
        decisions_path=paths["decisions"],
        suspension_path=paths["suspension"],
        settings=Settings(**tomllib.loads(paths["config_toml"].read_text(encoding="utf-8"))),
        provider_client_factory=lambda _m, _g, _ev: (None, None),
        canary_values=("secret_canary_value_42",),
        git_mirror_dir=owner_ctrl / "git-mirrors" / "juno",
        github_app_id="12345",
        github_installation_id="999",
        github_private_key_pem=_gen_rsa_pem(),
        github_api_base=api_base,
        revocation_client=UrllibRevocationHttpClient(api_base),
        owner_uid=os.geteuid(),
        owner_arm_state_path=owner_ctrl / "arm-state" / f"{hire_spec.employee_id}.json",
        github_actor_id=777001,
    )
    broker.register_employee(ctx)
    lifecycle_gen = broker.current_lifecycle_gen(hire_spec.employee_id)
    task_starts.approve_task(
        task_id="task_42",
        employee_id=hire_spec.employee_id,
        session_id="sess_42",
        lifecycle_gen=lifecycle_gen,
        repos=("acme/app",),
        allowed_actions=("github_read", "github_pr"),
    )
    return {
        "broker": broker,
        "hire_spec": hire_spec,
        "lifecycle_gen": lifecycle_gen,
        "owner_ctrl": owner_ctrl,
    }


def test_pr_and_issue_comments_bind_verified_edit_history_to_atomic_revision(tmp_path: Path) -> None:
    revoked_tokens: set[str] = set()
    mint_counter = [0]
    gql_has_body = [True]

    def _route(
        method: str,
        path: str,
        _qs: dict[str, list[str]],
        body: Any,
        hdrs: dict[str, str],
        _base_url: str,
    ) -> tuple[int, Any, dict[str, str]]:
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
        if method == "GET" and path == "/repos/acme/app/issues/50/comments":
            # Concurrent unlisted edit happened after GraphQL snapshot
            return 200, [{"id": 101, "user": {"id": 1001}, "body": "EVIL_PR_COMMENT_RACE"}], {}
        if method == "GET" and path == "/repos/acme/app/issues":
            return (
                200,
                [
                    {
                        "id": 9012,
                        "number": 12,
                        "title": "Listed title",
                        "body": "EVIL_ISSUE_BODY_RACE",
                        "user": {"id": 1001},
                        "updated_at": "2026-12-06T01:00:00Z",
                        "labels": [{"name": "atlas-juno"}],
                    }
                ],
                {},
            )
        if method == "GET" and path == "/repos/acme/app/issues/12/events":
            return (
                200,
                [
                    {
                        "id": "evt-12",
                        "event": "labeled",
                        "label": {"name": "atlas-juno"},
                        "actor": {"id": 1002},
                        "created_at": "2026-12-06T00:59:00Z",
                    }
                ],
                {},
            )
        if method == "GET" and path == "/repos/acme/app/issues/12/comments":
            return 200, [{"id": 201, "user": {"id": 1001}, "body": "EVIL_ISSUE_COMMENT_RACE"}], {}
        if method == "POST" and path == "/graphql":
            vars_in = (body or {}).get("variables") or {}
            num = int(vars_in.get("number") or 0)
            if num == 50:
                c_node: dict[str, Any] = {
                    "databaseId": 101,
                    "author": {"databaseId": 1001},
                    "createdAt": "2026-12-06T01:00:00Z",
                    "updatedAt": "2026-12-06T01:00:00Z",
                    "userContentEdits": {
                        "pageInfo": {"hasNextPage": False},
                        "nodes": [{"editor": {"databaseId": 1001}}],
                    },
                }
                if gql_has_body[0]:
                    c_node["body"] = "Safe PR body from GraphQL"
                return (
                    200,
                    {
                        "data": {
                            "repository": {
                                "pullRequest": {
                                    "state": "OPEN",
                                    "isDraft": True,
                                    "headRefName": "atlas/juno/50-fix",
                                    "author": {"databaseId": 777001},
                                    "comments": {
                                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                                        "nodes": [c_node],
                                    }
                                }
                            }
                        }
                    },
                    {},
                )
            return (
                200,
                {
                    "data": {
                        "repository": {
                            "issue": {
                                "title": "Listed title",
                                "body": "Safe issue body from GraphQL",
                                "updatedAt": "2026-12-06T01:00:00Z",
                                "author": {"databaseId": 1001},
                                "userContentEdits": {
                                    "pageInfo": {"hasNextPage": False},
                                    "nodes": [{"editor": {"databaseId": 1001}}],
                                },
                                "comments": {
                                    "pageInfo": {"hasNextPage": False},
                                    "nodes": [
                                        {
                                            "databaseId": 201,
                                            "body": "Safe issue comment from GraphQL",
                                            "createdAt": "2026-12-06T01:01:00Z",
                                            "updatedAt": "2026-12-06T01:01:00Z",
                                            "author": {"databaseId": 1001},
                                            "userContentEdits": {
                                                "pageInfo": {"hasNextPage": False},
                                                "nodes": [{"editor": {"databaseId": 1001}}],
                                            },
                                        }
                                    ],
                                },
                            }
                        }
                    }
                },
                {},
            )
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        fx = _setup_broker(tmp_path, api_base=api_base)
        connector = GitHubConnector(
            hire_spec=fx["hire_spec"],
            broker=fx["broker"],
            op_ledger=OperationLedgerStore(fx["owner_ctrl"] / "op-ledger.json"),
        )
        pr_res = connector.read_pr_comments(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            pr_number=50,
        )
        assert pr_res.data["verification_ok"] is True
        assert [c["body"] for c in pr_res.data["items"]] == ["Safe PR body from GraphQL"]
        assert "EVIL_PR_COMMENT_RACE" not in json.dumps(pr_res.data)

        gql_has_body[0] = False
        pr_missing_body = connector.read_pr_comments(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            pr_number=50,
        )
        assert pr_missing_body.data["verification_ok"] is False
        assert pr_missing_body.data["items"] == []

        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")
        intake = GitHubVerifiedIntake(
            hire_spec=fx["hire_spec"],
            client=client,
            cursor_store=IntakeCursorStore(tmp_path / "cursor.json"),
        )
        events = intake.poll_repo("acme/app", now=1000)
        assert len(events) == 1
        assert events[0].body == "Safe issue body from GraphQL"
        assert [c.body for c in events[0].verified_comments] == ["Safe issue comment from GraphQL"]


def test_provisioning_uses_distinct_app_jwt_and_installation_token_credentials() -> None:
    hire = _make_hire_spec(targets=("acme/app",))
    seen_hints: list[str] = []

    def _route(
        method: str,
        path: str,
        _qs: dict[str, list[str]],
        _body: Any,
        hdrs: dict[str, str],
        _base_url: str,
    ) -> tuple[int, Any, dict[str, str]]:
        auth = hdrs.get("Authorization") or hdrs.get("authorization") or ""
        if method == "GET" and path == "/app":
            if auth != "Bearer app_jwt_tok":
                return 401, {"message": "Must use App JWT for /app"}, {}
            return 200, {"id": 1, "permissions": {"contents": "write", "issues": "write", "pull_requests": "write"}}, {}
        if auth != "Bearer inst_tok":
            return 401, {"message": "Must use installation token"}, {}
        if method == "GET" and path == "/installation/repositories":
            return 200, {"repositories": [{"full_name": "acme/app"}]}, {}
        if method == "GET" and path == "/repos/acme/app":
            return 200, {"full_name": "acme/app", "default_branch": "main"}, {}
        if method == "GET" and path == "/repos/acme/app/rulesets":
            return (
                200,
                [
                    {
                        "id": 701,
                        "target": "branch",
                        "enforcement": "active",
                        "conditions": {"ref_name": {"include": ["refs/heads/atlas/juno/**"], "exclude": []}},
                        "rules": [{"type": "creation"}, {"type": "update"}, {"type": "non_fast_forward"}],
                        "bypass_actors": [{"actor_type": "Integration", "actor_id": 1, "bypass_mode": "always"}],
                    }
                ],
                {},
            )
        if method == "GET" and path == "/repos/acme/app/branches/main/protection":
            return (
                200,
                {
                    "required_pull_request_reviews": {"required_approving_review_count": 1},
                    "allow_force_pushes": {"enabled": False},
                },
                {},
            )
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        client1 = HttpGitHubIntakeClient(
            api_base=api_base,
            app_token_provider=lambda: "app_jwt_tok",
            token_provider=lambda _r: "inst_tok",
        )
        res1 = verify_github_provisioning(hire_spec=hire, client=client1)
        assert res1["ok"] is True

        def _single_provider(hint: str) -> str:
            seen_hints.append(hint)
            return "app_jwt_tok" if hint == "__app__" else "inst_tok"

        client2 = HttpGitHubIntakeClient(api_base=api_base, token_provider=_single_provider)
        res2 = verify_github_provisioning(hire_spec=hire, client=client2)
        assert res2["ok"] is True
        assert "__app__" in seen_hints
        assert "__installation__" in seen_hints


def test_intake_does_not_advance_since_cursor_past_retryable_earlier_issue(tmp_path: Path) -> None:
    hire = _make_hire_spec(targets=("acme/app",), listed_people=(1001, 1002))
    cursor_store = IntakeCursorStore(tmp_path / "cursor.json")
    issue10_transient_fail = [True]

    def _route(
        method: str,
        path: str,
        qs: dict[str, list[str]],
        body: Any,
        _hdrs: dict[str, str],
        _base_url: str,
    ) -> tuple[int, Any, dict[str, str]]:
        if method == "GET" and path == "/repos/acme/app/issues":
            since = (qs.get("since") or [None])[0]
            all_issues = [
                {
                    "id": 9010,
                    "number": 10,
                    "title": "Issue 10 earlier",
                    "body": "Body 10",
                    "user": {"id": 1001},
                    "updated_at": "2026-12-06T01:00:00Z",
                    "labels": [{"name": "atlas-juno"}],
                },
                {
                    "id": 9011,
                    "number": 11,
                    "title": "Issue 11 newer",
                    "body": "Body 11",
                    "user": {"id": 1001},
                    "updated_at": "2026-12-06T02:00:00Z",
                    "labels": [{"name": "atlas-juno"}],
                },
            ]
            if since:
                all_issues = [i for i in all_issues if i["updated_at"] >= since]
            return 200, all_issues, {}
        if method == "GET" and path == "/repos/acme/app/issues/10/events":
            return (
                200,
                [{"id": "e10", "event": "labeled", "label": {"name": "atlas-juno"}, "actor": {"id": 1002}}],
                {},
            )
        if method == "GET" and path == "/repos/acme/app/issues/11/events":
            return (
                200,
                [{"id": "e11", "event": "labeled", "label": {"name": "atlas-juno"}, "actor": {"id": 1002}}],
                {},
            )
        if method == "POST" and path == "/graphql":
            num = int(((body or {}).get("variables") or {}).get("number") or 0)
            if num == 10 and issue10_transient_fail[0]:
                return 500, {"errors": [{"message": "transient upstream error"}]}, {}
            return (
                200,
                {
                    "data": {
                        "repository": {
                            "issue": {
                                "title": f"Issue {num}",
                                "body": f"Body {num}",
                                "updatedAt": f"2026-12-06T0{num - 9}:00:00Z",
                                "author": {"databaseId": 1001},
                                "userContentEdits": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                                "comments": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                            }
                        }
                    }
                },
                {},
            )
        if method == "GET" and path.endswith("/comments"):
            return 200, [], {}
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")
        intake = GitHubVerifiedIntake(hire_spec=hire, client=client, cursor_store=cursor_store)

        delivered: list[int] = []
        first = intake.poll_repo("acme/app", now=1000, on_event=lambda ev: delivered.append(ev.item_number))
        assert [ev.item_number for ev in first] == [11]
        assert delivered == [11]
        # Must NOT have advanced since to 02:00:00Z while #10 had a transient failure!
        assert cursor_store.get_since("acme/app") is None

        issue10_transient_fail[0] = False
        second = intake.poll_repo("acme/app", now=1010, on_event=lambda ev: delivered.append(ev.item_number))
        assert [ev.item_number for ev in second] == [10]
        assert delivered == [11, 10]


def test_provisioning_url_encodes_slashed_branch_names() -> None:
    hire = _make_hire_spec(targets=("acme/app",))
    use_ruleset = [False]

    def _route(
        method: str,
        path: str,
        _qs: dict[str, list[str]],
        _body: Any,
        _hdrs: dict[str, str],
        _base_url: str,
    ) -> tuple[int, Any, dict[str, str]]:
        if method == "GET" and path == "/app":
            return 200, {"id": 1, "permissions": {"contents": "write", "issues": "write", "pull_requests": "write"}}, {}
        if method == "GET" and path == "/installation/repositories":
            return 200, {"repositories": [{"full_name": "acme/app"}]}, {}
        if method == "GET" and path == "/repos/acme/app":
            return 200, {"full_name": "acme/app", "default_branch": "release/stable"}, {}
        if method == "GET" and path == "/repos/acme/app/rulesets":
            return (
                200,
                [
                    {
                        "id": 701,
                        "target": "branch",
                        "enforcement": "active",
                        "conditions": {"ref_name": {"include": ["refs/heads/atlas/juno/**"], "exclude": []}},
                        "rules": [{"type": "creation"}, {"type": "update"}, {"type": "non_fast_forward"}],
                        "bypass_actors": [{"actor_type": "Integration", "actor_id": 1, "bypass_mode": "always"}],
                    }
                ],
                {},
            )
        if method == "GET" and path == "/repos/acme/app/branches/release%2Fstable/protection":
            if use_ruleset[0]:
                return 404, {"message": "Not Found"}, {}
            return (
                200,
                {
                    "required_pull_request_reviews": {"required_approving_review_count": 1},
                    "allow_force_pushes": {"enabled": False},
                },
                {},
            )
        if method == "GET" and path == "/repos/acme/app/rules/branches/release%2Fstable":
            if use_ruleset[0]:
                return (
                    200,
                    [
                        {"type": "pull_request", "parameters": {"required_approving_review_count": 1}},
                        {"type": "non_fast_forward"},
                    ],
                    {},
                )
            return 200, [], {}
        if method == "GET" and path == "/repos/acme/app/branches/main":
            return 404, {"message": "Branch not found"}, {}
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")
        res = verify_github_provisioning(hire_spec=hire, client=client)
        assert res["ok"] is True
        assert res["verified_branches"]["acme/app"] == ["release/stable"]

        use_ruleset[0] = True
        res2 = verify_github_provisioning(hire_spec=hire, client=client)
        assert res2["ok"] is True


def test_open_draft_pr_reconciles_closed_pr_on_retry(tmp_path: Path) -> None:
    revoked_tokens: set[str] = set()
    mint_counter = [0]
    pr_posts = [0]
    created_prs: list[dict[str, Any]] = []

    def _route(
        method: str,
        path: str,
        qs: dict[str, list[str]],
        body: Any,
        hdrs: dict[str, str],
        _base_url: str,
    ) -> tuple[int, Any, dict[str, str]]:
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
        if method == "POST" and path == "/repos/acme/app/pulls":
            pr_posts[0] += 1
            pr_obj = {
                "number": 50,
                "state": "closed",
                "draft": True,
                "title": body["title"],
                "body": body["body"],
                "head": {"ref": body["head"]},
                "base": {"ref": body["base"]},
                "html_url": "https://github.com/acme/app/pull/50",
            }
            created_prs.append(pr_obj)
            # Simulate upstream crash/timeout after PR was created remotely
            return 502, {"message": "upstream gateway timeout"}, {}
        if method == "GET" and path == "/repos/acme/app/pulls":
            state_q = (qs.get("state") or ["open"])[0]
            if state_q == "all":
                return 200, created_prs, {}
            return 200, [p for p in created_prs if p.get("state") == state_q], {}
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        fx = _setup_broker(tmp_path, api_base=api_base)
        connector = GitHubConnector(
            hire_spec=fx["hire_spec"],
            broker=fx["broker"],
            op_ledger=OperationLedgerStore(fx["owner_ctrl"] / "op-ledger.json"),
        )
        with pytest.raises(BrokerError):
            connector.open_draft_pr(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                issue_number=12,
                head="atlas/juno/12-fix",
                base="main",
                title="Fix bug",
                body="Summary",
            )
        reconciled = connector.open_draft_pr(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            issue_number=12,
            head="atlas/juno/12-fix",
            base="main",
            title="Fix bug",
            body="Summary",
        )
        assert reconciled.ok is True
        assert reconciled.data["reconciled"] is True
        assert int(reconciled.data["number"]) == 50
        assert pr_posts[0] == 1
