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
from atlas.employees.cli_ops import _employee_paths, emp_hire
from atlas.employees.daily_summary import build_employee_daily_summary
from atlas.employees.hire import HireSpec, ModelPriceSpec, load_and_verify_hire
from atlas.employees.registry import EmployeeSuspensionStore
from atlas.employees.signing import DecisionVerifier, InMemoryKeyStore, generate_owner_ed25519_key
from atlas.employees.tripwire import clear_tripwire_append_flag
from atlas.usage import (
    begin_pending_call,
    reconcile_pending_call,
    usage_state_path,
)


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


def test_read_pr_comments_enforces_own_open_draft_pr_and_employee_branch(tmp_path: Path) -> None:
    revoked_tokens: set[str] = set()
    mint_counter = [0]

    pr_specs: dict[int, dict[str, Any]] = {
        50: {
            "state": "OPEN",
            "isDraft": True,
            "headRefName": "atlas/juno/50-fix",
            "author_id": 888888,  # foreign PR author
            "rest_state": "open",
            "rest_draft": True,
            "body": "Foreign PR secret note",
        },
        51: {
            "state": "CLOSED",
            "isDraft": True,
            "headRefName": "atlas/juno/51-fix",
            "author_id": 777001,
            "rest_state": "closed",
            "rest_draft": True,
            "body": "Closed PR feedback",
        },
        52: {
            "state": "OPEN",
            "isDraft": False,
            "headRefName": "atlas/juno/52-fix",
            "author_id": 777001,
            "rest_state": "open",
            "rest_draft": False,
            "body": "Ready PR feedback",
        },
        53: {
            "state": "OPEN",
            "isDraft": True,
            "headRefName": "feature/other",
            "author_id": 777001,
            "rest_state": "open",
            "rest_draft": True,
            "body": "Foreign branch PR feedback",
        },
        54: {
            "state": "OPEN",
            "isDraft": True,
            "headRefName": "atlas/juno/54-fix",
            "author_id": 777001,
            "rest_state": "open",
            "rest_draft": True,
            "body": "Valid feedback",
        },
    }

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
        if method == "GET" and path == "/repos/acme/app/pulls/50":
            spec = pr_specs[50]
            return (
                200,
                {
                    "number": 50,
                    "state": spec["rest_state"],
                    "draft": spec["rest_draft"],
                    "user": {"id": spec["author_id"]},
                    "head": {"ref": spec["headRefName"]},
                },
                {},
            )
        if method == "GET" and path == "/repos/acme/app/issues/50/comments":
            return 200, [{"id": 999, "user": {"id": 1001}, "body": "Leaked foreign PR comment"}], {}
        if method == "POST" and path == "/graphql":
            pr_num = int(((body or {}).get("variables") or {}).get("number") or 0)
            spec = pr_specs[pr_num]
            return (
                200,
                {
                    "data": {
                        "repository": {
                            "pullRequest": {
                                "state": spec["state"],
                                "isDraft": spec["isDraft"],
                                "headRefName": spec["headRefName"],
                                "author": {"databaseId": spec["author_id"]},
                                "comments": {
                                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                                    "nodes": [
                                        {
                                            "databaseId": 100 + pr_num,
                                            "body": spec["body"],
                                            "createdAt": "2026-12-06T01:00:00Z",
                                            "updatedAt": "2026-12-06T01:00:00Z",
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
        broker: OwnerKeyBroker = fx["broker"]
        connector = GitHubConnector(
            hire_spec=fx["hire_spec"],
            broker=broker,
            op_ledger=OperationLedgerStore(fx["owner_ctrl"] / "op-ledger.json"),
        )

        for disallowed_pr in (50, 51, 52, 53):
            with pytest.raises(BrokerError) as exc_info:
                connector.read_pr_comments(
                    task_id="task_42",
                    session_id="sess_42",
                    lifecycle_gen=fx["lifecycle_gen"],
                    repo="acme/app",
                    pr_number=disallowed_pr,
                )
            assert exc_info.value.code == "scope_denied"

        # REST PR comments read path directly via broker must also enforce ownership/state/draft/branch.
        with pytest.raises(BrokerError) as rest_exc:
            broker.connector_call(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                connector="github",
                action="github_read",
                repo="acme/app",
                payload={"pr_number": 50, "comments": True},
            )
        assert rest_exc.value.code == "scope_denied"

        ok_res = connector.read_pr_comments(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            pr_number=54,
        )
        assert ok_res.data["verification_ok"] is True
        assert [c["id"] for c in ok_res.data["items"]] == [154]
        assert [c["body"] for c in ok_res.data["items"]] == ["Valid feedback"]


def test_intake_cursor_uses_rest_snapshot_and_does_not_skip_later_retryable_issue(tmp_path: Path) -> None:
    hire_spec = _make_hire_spec()
    fail_11 = [True]
    single_only = [False]

    def _route(
        method: str,
        path: str,
        qs: dict[str, list[str]],
        body: Any,
        _hdrs: dict[str, str],
        _base_url: str,
    ) -> tuple[int, Any, dict[str, str]]:
        if method == "GET" and path == "/repos/acme/app/issues":
            all_issues = [
                {
                    "number": 10,
                    "title": "Issue 10",
                    "body": "Body 10",
                    "user": {"id": 1001},
                    "labels": [{"name": "atlas-juno"}],
                    "updated_at": "2026-12-06T01:00:00Z",
                },
            ]
            if not single_only[0]:
                all_issues.append(
                    {
                        "number": 11,
                        "title": "Issue 11",
                        "body": "Body 11",
                        "user": {"id": 1001},
                        "labels": [{"name": "atlas-juno"}],
                        "updated_at": "2026-12-06T02:00:00Z",
                    }
                )
            since_vals = qs.get("since") or []
            if since_vals and since_vals[0]:
                since = since_vals[0]
                all_issues = [i for i in all_issues if i["updated_at"] >= since]
            return 200, all_issues, {}
        if method == "GET" and path == "/repos/acme/app/issues/10/events":
            return 200, [{"id": 5010, "event": "labeled", "label": {"name": "atlas-juno"}, "actor": {"id": 1001}}], {}
        if method == "GET" and path == "/repos/acme/app/issues/11/events":
            return 200, [{"id": 5011, "event": "labeled", "label": {"name": "atlas-juno"}, "actor": {"id": 1001}}], {}
        if method == "POST" and path == "/graphql":
            num = int(((body or {}).get("variables") or {}).get("number") or 0)
            if num == 11 and fail_11[0]:
                return 500, {"errors": [{"message": "transient outage"}]}, {}
            # Issue #10 was concurrently edited after REST listing -> GraphQL updatedAt jumps to 05:00!
            gql_updated = "2026-12-06T05:00:00Z" if num == 10 else "2026-12-06T02:00:00Z"
            return (
                200,
                {
                    "data": {
                        "repository": {
                            "issue": {
                                "title": f"Issue {num}",
                                "body": f"Body {num}",
                                "updatedAt": gql_updated,
                                "author": {"databaseId": 1001},
                                "userContentEdits": {
                                    "pageInfo": {"hasNextPage": False},
                                    "nodes": [{"editor": {"databaseId": 1001}}],
                                },
                                "comments": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                            }
                        }
                    }
                },
                {},
            )
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")

        # Case A: on_event delivery where #10 succeeds (GraphQL updatedAt=05:00) and #11 hits transient 500
        cursor_a = IntakeCursorStore(tmp_path / "cursor-a.json")
        intake_a = GitHubVerifiedIntake(hire_spec=hire_spec, client=client, cursor_store=cursor_a)
        delivered_a: list[int] = []
        fail_11[0] = True
        evs_1 = intake_a.poll_repo("acme/app", on_event=lambda ev: delivered_a.append(ev.item_number))
        assert [e.item_number for e in evs_1] == [10]
        assert delivered_a == [10]
        assert cursor_a.get_since("acme/app") is None

        fail_11[0] = False
        evs_2 = intake_a.poll_repo("acme/app", on_event=lambda ev: delivered_a.append(ev.item_number))
        assert [e.item_number for e in evs_2] == [11]
        assert delivered_a == [10, 11]
        assert cursor_a.get_since("acme/app") == "2026-12-06T02:00:00Z"

        # Case B: manual acknowledge_event after poll 1 failure must NOT advance since past #11
        cursor_b = IntakeCursorStore(tmp_path / "cursor-b.json")
        intake_b = GitHubVerifiedIntake(hire_spec=hire_spec, client=client, cursor_store=cursor_b)
        fail_11[0] = True
        manual_1 = intake_b.poll_repo("acme/app")
        assert [e.item_number for e in manual_1] == [10]
        intake_b.acknowledge_event(manual_1[0])
        assert cursor_b.get_since("acme/app") is None

        fail_11[0] = False
        manual_2 = intake_b.poll_repo("acme/app")
        assert [e.item_number for e in manual_2] == [11]
        intake_b.acknowledge_event(manual_2[0])
        assert cursor_b.get_since("acme/app") == "2026-12-06T02:00:00Z"

        # Case C: single issue with no failure still bounds since by REST updated_at (01:00), not GraphQL updatedAt (05:00)
        single_only[0] = True
        cursor_c = IntakeCursorStore(tmp_path / "cursor-c.json")
        intake_c = GitHubVerifiedIntake(hire_spec=hire_spec, client=client, cursor_store=cursor_c)
        single_evs = intake_c.poll_repo("acme/app", on_event=lambda _ev: None)
        assert [e.item_number for e in single_evs] == [10]
        assert cursor_c.get_since("acme/app") == "2026-12-06T01:00:00Z"


def test_daily_summary_period_spend_includes_reconciled_only_month(tmp_path: Path) -> None:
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
        monthly_budget_usd="10.00",
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 3600,
    )
    paths = _employee_paths(base_dir, "juno")
    clear_tripwire_append_flag(paths["events_jsonl"])

    cfg_settings = Settings(**tomllib.loads(paths["config_toml"].read_text(encoding="utf-8")))
    emp_settings = cfg_settings.model_copy(update={"state_dir": paths["control_dir"]})

    call_ts = float(now - 300)
    ym = time.strftime("%Y-%m", time.localtime(call_ts))
    begin_pending_call(
        emp_settings,
        call_id="call_reconciled_only",
        estimated_max_cost_usd=Decimal("1.2500"),
        session_id="sess_r1",
        now=call_ts,
    )
    reconcile_pending_call(
        emp_settings,
        call_id="call_reconciled_only",
        book_conservative=True,
    )

    # Simulate reconciled-only state for the month (no .jsonl file and no entry in state["months"]).
    state_file = usage_state_path(emp_settings)
    state_data = json.loads(state_file.read_text(encoding="utf-8"))
    state_data["months"].pop(ym, None)
    state_file.write_text(json.dumps(state_data, separators=(",", ":"), sort_keys=True), encoding="utf-8")

    usage_folder = paths["control_dir"] / "usage"
    assert not (usage_folder / f"{ym}.jsonl").exists()
    assert ym not in state_data["months"]

    summary = build_employee_daily_summary(
        employee="juno",
        base_dir=base_dir,
        hours=24,
        now=now,
    )
    assert summary.month_spend_usd == Decimal("1.2500")
    assert summary.period_spend_usd == Decimal("1.2500")
