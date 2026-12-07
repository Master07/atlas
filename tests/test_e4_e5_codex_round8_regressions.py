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
from atlas.connectors.base import ConnectorError
from atlas.connectors.github.client import GitHubConnector, OperationLedgerStore
from atlas.connectors.github.intake import (
    GitHubVerifiedIntake,
    HttpGitHubIntakeClient,
    IntakeCursorStore,
)
from atlas.employees.cli_ops import _employee_paths, emp_hire
from atlas.employees.hire import HireSpec, ModelPriceSpec, load_and_verify_hire
from atlas.employees.registry import EmployeeSuspensionStore
from atlas.employees.scope import ScopeDeniedError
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
        tool_allowlist=("fs_read", "gh_read_issue", "gh_open_draft_pr", "gh_request_review"),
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
        allowed_actions=("github_read", "github_pr", "github_request_review"),
    )
    return {
        "broker": broker,
        "hire_spec": hire_spec,
        "lifecycle_gen": lifecycle_gen,
        "owner_ctrl": owner_ctrl,
    }


def test_concurrent_rename_during_graphql_fetch_is_rejected_in_intake_and_read_issue(tmp_path: Path) -> None:
    hire_spec = _make_hire_spec()
    revoked_tokens: set[str] = set()
    mint_counter = [0]
    active_issue = [60]
    event_calls: dict[int, int] = {}
    poll61_second_pass = [False]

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
        if method == "GET" and path == "/repos/acme/app/issues":
            num = active_issue[0]
            return (
                200,
                [
                    {
                        "number": num,
                        "title": "Original Title",
                        "body": "Body",
                        "user": {"id": 1001},
                        "labels": [{"name": "atlas-juno"}],
                        "updated_at": "2026-12-06T01:00:00Z",
                    }
                ],
                {},
            )
        if method == "GET" and path.startswith("/repos/acme/app/issues/") and path.endswith("/events"):
            num = int(path.split("/")[-2])
            count = event_calls.get(num, 0) + 1
            event_calls[num] = count
            base_evs = [
                {"id": 5000 + num, "event": "labeled", "label": {"name": "atlas-juno"}, "actor": {"id": 1001}}
            ]
            if num == 60 and count >= 2:
                base_evs.append(
                    {
                        "id": 9001,
                        "event": "renamed",
                        "actor": {"id": 9999},
                        "rename": {"from": "Original Title", "to": "INJECTED_CONCURRENT_RENAME_TITLE"},
                    }
                )
            elif num == 61 and (count >= 2 or poll61_second_pass[0]):
                base_evs.append(
                    {
                        "id": 9002,
                        "event": "renamed",
                        "actor": {"id": 1002},
                        "rename": {"from": "Old", "to": "Newer Title"},
                    }
                )
            elif num == 62 and count >= 2:
                base_evs.append(
                    {
                        "id": 9003,
                        "event": "renamed",
                        "actor": {"id": 9999},
                        "rename": {"from": "Original", "to": "INJECTED_CONCURRENT_RENAME_TITLE"},
                    }
                )
            elif num == 63 and count >= 2:
                base_evs.append(
                    {
                        "id": 9004,
                        "event": "renamed",
                        "actor": {"id": 1002},
                        "rename": {"from": "Old", "to": "Newer Title"},
                    }
                )
            return 200, base_evs, {}
        if method == "POST" and path == "/graphql":
            num = int(((body or {}).get("variables") or {}).get("number") or 0)
            if num in (60, 62):
                title = "INJECTED_CONCURRENT_RENAME_TITLE"
            elif num == 61 and not poll61_second_pass[0]:
                title = "Old"
            elif num == 61 and poll61_second_pass[0]:
                title = "Newer Title"
            else:
                title = "Old"
            return (
                200,
                {
                    "data": {
                        "repository": {
                            "issue": {
                                "number": num,
                                "title": title,
                                "body": "Clean GraphQL body",
                                "updatedAt": "2026-12-06T01:00:00Z",
                                "author": {"databaseId": 1001},
                                "userContentEdits": {
                                    "pageInfo": {"hasNextPage": False},
                                    "nodes": [{"editor": {"databaseId": 1001}}],
                                },
                                "comments": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []},
                            }
                        }
                    }
                },
                {},
            )
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        # Subtest A: Intake rejects unlisted rename occurring between events check & GraphQL fetch
        audits_a: list[dict[str, Any]] = []
        client_intake = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")
        intake_a = GitHubVerifiedIntake(
            hire_spec=hire_spec,
            client=client_intake,
            cursor_store=IntakeCursorStore(tmp_path / "cursor-a.json"),
            audit_callback=lambda row: audits_a.append(row),
        )
        active_issue[0] = 60
        evs_60 = intake_a.poll_repo("acme/app", now=1000)
        assert evs_60 == []
        assert any(a.get("event") == "unlisted_issue_renamer_denied" for a in audits_a)

        # Subtest B: Intake rejects inconsistent listed rename during GraphQL fetch, blocks cursor, recovers next poll
        cursor_b = IntakeCursorStore(tmp_path / "cursor-b.json")
        intake_b = GitHubVerifiedIntake(hire_spec=hire_spec, client=client_intake, cursor_store=cursor_b)
        active_issue[0] = 61
        poll61_second_pass[0] = False
        evs_61_first = intake_b.poll_repo("acme/app", now=1000, on_event=lambda _ev: None)
        assert evs_61_first == []
        assert cursor_b.get_since("acme/app") is None

        poll61_second_pass[0] = True
        evs_61_second = intake_b.poll_repo("acme/app", now=1010, on_event=lambda _ev: None)
        assert len(evs_61_second) == 1
        assert evs_61_second[0].title == "Newer Title"

        # Subtest C: GitHubConnector.read_issue rejects TOCTOU unlisted rename (ScopeDeniedError) & listed mismatch (ConnectorError)
        fx = _setup_broker(tmp_path, api_base=api_base)
        connector = GitHubConnector(
            hire_spec=fx["hire_spec"],
            broker=fx["broker"],
            op_ledger=OperationLedgerStore(fx["owner_ctrl"] / "op-ledger.json"),
        )
        with pytest.raises(ScopeDeniedError):
            connector.read_issue(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                issue_number=62,
            )
        with pytest.raises(ConnectorError) as err_63:
            connector.read_issue(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                issue_number=63,
            )
        assert err_63.value.code == "unverifiable_issue_history"


def test_request_review_requires_owner_ready_handoff_and_blocks_draft_pr(tmp_path: Path) -> None:
    revoked_tokens: set[str] = set()
    mint_counter = [0]
    review_posts: list[int] = []
    prs: dict[int, dict[str, Any]] = {
        91: {"number": 91, "state": "open", "draft": False, "user": {"id": 9999}, "head": {"ref": "atlas/juno/91-foreign"}},
        92: {"number": 92, "state": "open", "draft": False, "user": {"id": 777001}, "head": {"ref": "feature/other"}},
    }
    next_pr = [50]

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
        if method == "POST" and path == "/repos/acme/app/pulls":
            num = next_pr[0]
            next_pr[0] += 1
            pr_obj = {
                "number": num,
                "state": "open",
                "draft": bool((body or {}).get("draft")),
                "title": (body or {}).get("title"),
                "body": (body or {}).get("body"),
                "head": {"ref": (body or {}).get("head")},
                "base": {"ref": (body or {}).get("base")},
                "user": {"id": 777001},
                "html_url": f"https://github.com/acme/app/pull/{num}",
            }
            prs[num] = pr_obj
            return 201, pr_obj, {}
        if method == "GET" and path.startswith("/repos/acme/app/pulls/"):
            num = int(path.rsplit("/", 1)[-1])
            if num in prs:
                return 200, prs[num], {}
        if method == "GET" and path == "/user/1001":
            return 200, {"id": 1001, "login": "alice-lead"}, {}
        if method == "GET" and path == "/users/alice-lead":
            return 200, {"id": 1001, "login": "alice-lead"}, {}
        if method == "POST" and path.startswith("/repos/acme/app/pulls/") and path.endswith("/requested_reviewers"):
            num = int(path.split("/pulls/", 1)[1].split("/", 1)[0])
            pr = prs.get(num)
            if pr is None:
                return 404, {"message": "Not Found"}, {}
            if pr.get("draft") is True:
                return 422, {"message": "Review cannot be requested on a draft pull request"}, {}
            review_posts.append(num)
            return 201, {"requested_reviewers": [{"login": r} for r in (body or {}).get("reviewers", [])]}, {}
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        fx = _setup_broker(tmp_path, api_base=api_base)
        connector = GitHubConnector(
            hire_spec=fx["hire_spec"],
            broker=fx["broker"],
            op_ledger=OperationLedgerStore(fx["owner_ctrl"] / "op-ledger.json"),
        )

        pr_res = connector.open_draft_pr(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            head="atlas/juno/12-fix",
            base="main",
            title="Fix bug",
            body="Summary",
            issue_number=12,
        )
        pr_num = int(pr_res.data["number"])
        assert prs[pr_num]["draft"] is True

        # Draft PR must be rejected BEFORE calling POST .../requested_reviewers (no HTTP 422 from GitHub).
        with pytest.raises(BrokerError) as draft_err:
            connector.request_review(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                pr_number=pr_num,
                reviewer_ids=(1001,),
                reviewer_logins=("alice-lead",),
            )
        assert draft_err.value.code == "pr_draft_not_ready"
        assert review_posts == []

        # Foreign-authored or non-employee-branch PR must be denied even if non-draft.
        for bad_pr in (91, 92):
            with pytest.raises(BrokerError) as scope_err:
                connector.request_review(
                    task_id="task_42",
                    session_id="sess_42",
                    lifecycle_gen=fx["lifecycle_gen"],
                    repo="acme/app",
                    pr_number=bad_pr,
                    reviewer_ids=(1001,),
                    reviewer_logins=("alice-lead",),
                )
            assert scope_err.value.code == "scope_denied"
        assert review_posts == []

        # After owner marks PR ready for review (draft=False), request_review succeeds cleanly.
        prs[pr_num]["draft"] = False
        ok_res = connector.request_review(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            pr_number=pr_num,
            reviewer_ids=(1001,),
            reviewer_logins=("alice-lead",),
        )
        assert ok_res.ok is True
        assert review_posts == [pr_num]
