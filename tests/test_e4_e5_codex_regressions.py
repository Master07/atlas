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

from atlas.broker.broker import EmployeeBrokerContext, OwnerKeyBroker
from atlas.broker.leases import InMemoryKekStore, LeaseStore, UrllibRevocationHttpClient
from atlas.broker.task_starts import TaskStartsStore
from atlas.config import Settings
from atlas.connectors.github.client import GitHubConnector, OperationLedgerStore
from atlas.connectors.github.intake import (
    GitHubVerifiedIntake,
    HttpGitHubIntakeClient,
    IntakeCursorStore,
)
from atlas.connectors.github.provisioning import GitHubProvisioningError, verify_github_provisioning
from atlas.employees.cli_ops import _employee_paths, _employee_settings_from_hire_spec, emp_hire
from atlas.employees.daily_summary import build_employee_daily_summary
from atlas.employees.hire import HireSpec, ModelPriceSpec, load_and_verify_hire
from atlas.employees.registry import EmployeeSuspensionStore
from atlas.employees.signing import DecisionVerifier, InMemoryKeyStore, generate_owner_ed25519_key
from atlas.employees.tripwire import clear_tripwire_append_flag
from atlas.usage import commit_employee_usage, decimal_cost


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
        tool_allowlist=("fs_read", "gh_read_issue", "gh_read_pr_comments", "gh_comment_issue"),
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
        allowed_actions=("github_read", "github_comment"),
    )
    return {
        "broker": broker,
        "hire_spec": hire_spec,
        "lifecycle_gen": lifecycle_gen,
        "owner_ctrl": owner_ctrl,
    }


def test_intake_paginates_issue_events_and_rejects_unlisted_relabeller_on_page_2(tmp_path: Path) -> None:
    hire = _make_hire_spec(targets=("acme/app",), listed_people=(1001, 1002))
    mode = ["multi_page"]

    def _route(
        method: str,
        path: str,
        qs: dict[str, list[str]],
        _body: Any,
        _hdrs: dict[str, str],
        base_url: str,
    ) -> tuple[int, Any, dict[str, str]]:
        if method == "GET" and path == "/repos/acme/app/issues":
            return (
                200,
                [
                    {
                        "id": 9040,
                        "number": 40,
                        "title": "Issue with >30 events",
                        "body": "Body",
                        "user": {"id": 1001},
                        "updated_at": "2026-12-06T03:00:00Z",
                        "labels": [{"name": "atlas-juno"}],
                    }
                ],
                {},
            )
        if method == "GET" and path == "/repos/acme/app/issues/40/events":
            page = int((qs.get("page") or ["1"])[0])
            if page == 1:
                if mode[0] == "cross_origin":
                    next_link = '<https://evil.example/repos/acme/app/issues/40/events?page=2>; rel="next"'
                else:
                    next_link = f'<{base_url}/repos/acme/app/issues/40/events?per_page=100&page=2>; rel="next"'
                return (
                    200,
                    [
                        {
                            "id": "evt-p1",
                            "event": "labeled",
                            "label": {"name": "atlas-juno"},
                            "actor": {"id": 1002},
                            "created_at": "2026-12-06T01:00:00Z",
                        }
                    ],
                    {"Link": next_link},
                )
            if page == 2:
                return (
                    200,
                    [
                        {
                            "id": "evt-p2-unlabel",
                            "event": "unlabeled",
                            "label": {"name": "atlas-juno"},
                            "actor": {"id": 1002},
                            "created_at": "2026-12-06T02:00:00Z",
                        },
                        {
                            "id": "evt-p2-relabel",
                            "event": "labeled",
                            "label": {"name": "atlas-juno"},
                            "actor": {"id": 9999},
                            "created_at": "2026-12-06T02:30:00Z",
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
                                "title": "Issue with >30 events",
                                "body": "Body",
                                "updatedAt": "2026-12-06T03:00:00Z",
                                "author": {"databaseId": 1001},
                                "userContentEdits": {"nodes": [], "pageInfo": {"hasNextPage": False}},
                                "comments": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                            }
                        }
                    }
                },
                {},
            )
        if method == "GET" and path == "/repos/acme/app/issues/40/comments":
            return 200, [], {}
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")
        intake = GitHubVerifiedIntake(
            hire_spec=hire,
            client=client,
            cursor_store=IntakeCursorStore(tmp_path / "cursor.json"),
        )
        assert intake.poll_repo("acme/app", now=1000) == []

        mode[0] = "cross_origin"
        assert intake.poll_repo("acme/app", now=1005) == []


def test_read_pr_comments_filters_unlisted_authors_editors_and_fails_closed_on_unverifiable_graphql(
    tmp_path: Path,
) -> None:
    gql_mode = ["ok"]
    revoked_tokens: set[str] = set()
    mint_counter = [0]

    def _route(
        method: str,
        path: str,
        qs: dict[str, list[str]],
        body: Any,
        hdrs: dict[str, str],
        base_url: str,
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
            page = int((qs.get("page") or ["1"])[0])
            if page == 1:
                return (
                    200,
                    [
                        {"id": 101, "user": {"id": 1001}, "body": "Listed lead feedback kept"},
                        {"id": 102, "user": {"id": 9999}, "body": "UNLISTED_AUTHOR_INJECT"},
                    ],
                    {"Link": f'<{base_url}/repos/acme/app/issues/50/comments?per_page=100&page=2>; rel="next"'},
                )
            return (
                200,
                [{"id": 103, "user": {"id": 1001}, "body": "UNLISTED_EDITOR_INJECT"}],
                {},
            )
        if method == "POST" and path == "/graphql":
            if gql_mode[0] != "ok":
                return 500, {"errors": [{"message": "graphql outage"}]}, {}
            after_cur = ((body or {}).get("variables") or {}).get("after")
            if after_cur == "cur_p2":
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
                                        "nodes": [
                                            {
                                                "databaseId": 103,
                                                "body": "UNLISTED_EDITOR_INJECT",
                                                "createdAt": "2026-12-06T01:02:00Z",
                                                "updatedAt": "2026-12-06T01:02:00Z",
                                                "author": {"databaseId": 1001},
                                                "userContentEdits": {
                                                    "pageInfo": {"hasNextPage": False},
                                                    "nodes": [{"editor": {"databaseId": 8888}}],
                                                },
                                            },
                                        ],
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
                            "pullRequest": {
                                "state": "OPEN",
                                "isDraft": True,
                                "headRefName": "atlas/juno/50-fix",
                                "author": {"databaseId": 777001},
                                "comments": {
                                    "pageInfo": {"hasNextPage": True, "endCursor": "cur_p2"},
                                    "nodes": [
                                        {
                                            "databaseId": 101,
                                            "body": "Listed lead feedback kept",
                                            "createdAt": "2026-12-06T01:00:00Z",
                                            "updatedAt": "2026-12-06T01:00:00Z",
                                            "author": {"databaseId": 1001},
                                            "userContentEdits": {
                                                "pageInfo": {"hasNextPage": False},
                                                "nodes": [{"editor": {"databaseId": 1001}}],
                                            },
                                        },
                                        {
                                            "databaseId": 102,
                                            "body": "UNLISTED_AUTHOR_INJECT",
                                            "createdAt": "2026-12-06T01:01:00Z",
                                            "updatedAt": "2026-12-06T01:01:00Z",
                                            "author": {"databaseId": 9999},
                                            "userContentEdits": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                                        },
                                    ],
                                }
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
        res = connector.read_pr_comments(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            pr_number=50,
        )
        assert res.data.get("verification_ok") is True
        items = list(res.data.get("items") or [])
        assert [int(c["id"]) for c in items] == [101]
        assert items[0]["body"] == "Listed lead feedback kept"
        assert "UNLISTED_AUTHOR_INJECT" not in json.dumps(res.data)
        assert "UNLISTED_EDITOR_INJECT" not in json.dumps(res.data)
        assert len(res.data.get("omitted_comments") or []) == 2

        gql_mode[0] = "fail"
        res_fail = connector.read_pr_comments(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            pr_number=50,
        )
        assert res_fail.data.get("verification_ok") is False
        assert res_fail.data.get("items") == []
        assert "Listed lead feedback kept" not in json.dumps(res_fail.data)


def test_intake_persists_pending_event_for_replay_until_acknowledged(tmp_path: Path) -> None:
    hire = _make_hire_spec(targets=("acme/app",), listed_people=(1001, 1002))
    cursor_path = tmp_path / "control" / "cursor.json"

    def _route(
        method: str,
        path: str,
        _qs: dict[str, list[str]],
        _body: Any,
        _hdrs: dict[str, str],
        _base_url: str,
    ) -> tuple[int, Any, dict[str, str]]:
        if method == "GET" and path == "/repos/acme/app/issues":
            return (
                200,
                [
                    {
                        "id": 9012,
                        "number": 12,
                        "title": "Crash-safe issue",
                        "body": "Body",
                        "user": {"id": 1001},
                        "updated_at": "2026-12-06T01:02:03Z",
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
                        "created_at": "2026-12-06T01:00:00Z",
                    }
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
                                "title": "Crash-safe issue",
                                "body": "Body",
                                "updatedAt": "2026-12-06T01:02:03Z",
                                "author": {"databaseId": 1001},
                                "userContentEdits": {"nodes": [], "pageInfo": {"hasNextPage": False}},
                                "comments": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                            }
                        }
                    }
                },
                {},
            )
        if method == "GET" and path == "/repos/acme/app/issues/12/comments":
            return 200, [], {}
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")
        intake1 = GitHubVerifiedIntake(
            hire_spec=hire,
            client=client,
            cursor_store=IntakeCursorStore(cursor_path),
        )
        # Crash before acknowledging
        first = intake1.poll_repo("acme/app", now=1000)
        assert len(first) == 1

        # Restart: unacknowledged event MUST replay cleanly
        intake2 = GitHubVerifiedIntake(
            hire_spec=hire,
            client=client,
            cursor_store=IntakeCursorStore(cursor_path),
        )

        def _failing_create(_ev: Any) -> None:
            raise RuntimeError("disk full during task creation")

        with pytest.raises(RuntimeError, match="disk full"):
            intake2.poll_repo("acme/app", now=1005, on_event=_failing_create)

        # Still pending -> replays cleanly and then acknowledges
        delivered: list[int] = []
        intake3 = GitHubVerifiedIntake(
            hire_spec=hire,
            client=client,
            cursor_store=IntakeCursorStore(cursor_path),
        )
        replayed = intake3.poll_repo(
            "acme/app",
            now=1010,
            on_event=lambda ev: delivered.append(ev.item_number),
        )
        assert len(replayed) == 1 and delivered == [12]

        # After durable acknowledgment -> restart does not replay duplicate
        intake4 = GitHubVerifiedIntake(
            hire_spec=hire,
            client=client,
            cursor_store=IntakeCursorStore(cursor_path),
        )
        assert intake4.poll_repo("acme/app", now=1020) == []


def test_provisioning_enumerates_all_installation_repository_pages() -> None:
    page2_repo = ["acme/secret-unlisted"]

    def _route(
        method: str,
        path: str,
        qs: dict[str, list[str]],
        _body: Any,
        _hdrs: dict[str, str],
        base_url: str,
    ) -> tuple[int, Any, dict[str, str]]:
        if method == "GET" and path == "/app":
            return 200, {"id": 1, "permissions": {"contents": "write", "issues": "write", "pull_requests": "write"}}, {}
        if method == "GET" and path == "/installation/repositories":
            page = int((qs.get("page") or ["1"])[0])
            if page == 1:
                return (
                    200,
                    {"total_count": 2, "repositories": [{"full_name": "acme/app"}]},
                    {"Link": f'<{base_url}/installation/repositories?per_page=100&page=2>; rel="next"'},
                )
            return 200, {"total_count": 2, "repositories": [{"full_name": page2_repo[0]}]}, {}
        if method == "GET" and path in ("/repos/acme/app", "/repos/acme/lib"):
            return 200, {"full_name": path.split("/repos/", 1)[1], "default_branch": "main"}, {}
        if method == "GET" and path in ("/repos/acme/app/rulesets", "/repos/acme/lib/rulesets"):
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
        if method == "GET" and path.endswith("/branches/main/protection"):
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
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")
        hire1 = _make_hire_spec(targets=("acme/app",))
        with pytest.raises(GitHubProvisioningError, match="acme/secret-unlisted"):
            verify_github_provisioning(hire_spec=hire1, client=client)

        page2_repo[0] = "acme/lib"
        hire2 = _make_hire_spec(targets=("acme/app", "acme/lib"))
        report = verify_github_provisioning(hire_spec=hire2, client=client)
        assert report["ok"] is True
        assert report["verified_repos"] == ["acme/app", "acme/lib"]


def test_comment_retry_reconciliation_searches_all_comment_pages(tmp_path: Path) -> None:
    hire = _make_hire_spec()

    class _PagedRetryBroker:
        def __init__(self) -> None:
            self.posts = 0
            self.fail_next = True
            self.pages: dict[int, list[dict[str, Any]]] = {
                1: [{"id": i, "body": f"old comment {i}"} for i in range(1, 31)],
                2: [],
            }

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
                    self.ok = True
                    self.url = ""

            if action == "github_comment":
                self.posts += 1
                created = {
                    "id": 9031,
                    "body": payload["body"],
                    "html_url": "https://github.com/acme/app/issues/12#issuecomment-9031",
                }
                self.pages[2].append(created)
                if self.fail_next:
                    self.fail_next = False
                    raise RuntimeError("502 timeout after remote commit")
                return _Reply(created)

            if action == "github_read" and payload.get("comments"):
                page = int(payload.get("page") or 1)
                return _Reply(
                    {
                        "items": self.pages.get(page, []),
                        "has_next_page": page == 1,
                    }
                )
            raise AssertionError(f"Unexpected call {action}: {payload}")

    broker = _PagedRetryBroker()
    connector = GitHubConnector(
        hire_spec=hire,
        broker=broker,
        op_ledger=OperationLedgerStore(tmp_path / "op-ledger.json"),
    )
    with pytest.raises(RuntimeError):
        connector.comment_issue(
            task_id="task_1",
            session_id="sess_1",
            lifecycle_gen=1,
            repo="acme/app",
            issue_number=12,
            body="Implemented fix on branch.",
        )
    res = connector.comment_issue(
        task_id="task_1",
        session_id="sess_1",
        lifecycle_gen=1,
        repo="acme/app",
        issue_number=12,
        body="Implemented fix on branch.",
    )
    assert res.ok is True
    assert res.data["reconciled"] is True
    assert int(res.data["id"]) == 9031
    assert broker.posts == 1


def test_daily_summary_period_spend_includes_intermediate_months(tmp_path: Path) -> None:
    ts_sep = int(time.mktime((2026, 9, 10, 12, 0, 0, 0, 0, -1)))
    ts_oct = int(time.mktime((2026, 10, 10, 12, 0, 0, 0, 0, -1)))
    ts_nov = int(time.mktime((2026, 11, 10, 12, 0, 0, 0, 0, -1)))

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
        monthly_budget_usd="50.00",
        duration_days=120,
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=ts_sep - 3600,
    )
    paths = _employee_paths(base_dir, "juno")
    clear_tripwire_append_flag(paths["events_jsonl"])

    verified = load_and_verify_hire(
        control_dir=paths["control_dir"],
        owner_keys_path=paths["trust_keys"],
        decisions_path=paths["decisions"],
        hire_json_path=paths["hire_json"],
        config_path=paths["config_toml"],
        now=ts_nov,
    )
    emp_settings = _employee_settings_from_hire_spec("juno", paths, verified.spec)
    price = verified.spec.model_price_usd.to_model_price()

    expected_total = Decimal("0")
    for idx, ts in enumerate((ts_sep, ts_oct, ts_nov), start=1):
        row = {
            "ts": float(ts),
            "model": emp_settings.model,
            "session_id": f"sess_{idx}",
            "input": 1_000_000 * idx,
            "cached": 0,
            "output": 100_000,
            "cache_write": 0,
        }
        commit_employee_usage(emp_settings, row, call_id=f"call_m_{idx}")
        expected_total += decimal_cost(price, row["input"], 0, row["output"], 0)

    summary = build_employee_daily_summary(
        employee="juno",
        base_dir=base_dir,
        hours=24 * 65,
        now=ts_nov + 3600,
    )
    assert summary.period_spend_usd == expected_total
