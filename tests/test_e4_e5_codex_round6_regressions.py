from __future__ import annotations

import contextlib
import http.server
import json
import os
import subprocess
import sys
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
from atlas.connectors.github.intake import HttpGitHubIntakeClient
from atlas.connectors.github.provisioning import (
    GitHubProvisioningError,
    verify_github_provisioning,
)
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
        allowed_actions=("github_read", "github_comment", "github_pr", "github_pr_reply"),
    )
    return {
        "broker": broker,
        "hire_spec": hire_spec,
        "lifecycle_gen": lifecycle_gen,
        "owner_ctrl": owner_ctrl,
    }


def test_broker_rejects_partial_graphql_pr_comment_responses_with_errors(tmp_path: Path) -> None:
    revoked_tokens: set[str] = set()
    mint_counter = [0]
    gql_mode = ["partial"]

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
        if method == "POST" and path == "/graphql":
            pr_num = int(((body or {}).get("variables") or {}).get("number") or 0)
            if gql_mode[0] == "outage":
                return 200, {"errors": [{"message": "upstream outage"}]}, {}
            if pr_num == 50:
                return (
                    200,
                    {
                        "errors": [{"message": "nested edit error"}],
                        "data": {
                            "repository": {
                                "pullRequest": {
                                    "state": "OPEN",
                                    "isDraft": True,
                                    "headRefName": "atlas/juno/50-fix",
                                    "author": {"databaseId": 888888},
                                    "comments": {
                                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                                        "nodes": [
                                            {
                                                "databaseId": 901,
                                                "body": "LEAKED_FOREIGN_PR_COMMENT",
                                                "createdAt": "2026-12-06T01:00:00Z",
                                                "updatedAt": "2026-12-06T01:00:00Z",
                                                "author": {"databaseId": 1001},
                                                "userContentEdits": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                                            }
                                        ],
                                    },
                                }
                            }
                        },
                    },
                    {},
                )
            return (
                200,
                {
                    "errors": [{"message": "nested edit error"}],
                    "data": {
                        "repository": {
                            "pullRequest": {
                                "state": "OPEN",
                                "isDraft": True,
                                "headRefName": "atlas/juno/54-fix",
                                "author": {"databaseId": 777001},
                                "comments": {
                                    "pageInfo": {"hasNextPage": False, "endCursor": None},
                                    "nodes": [
                                        {
                                            "databaseId": 902,
                                            "body": "PARTIAL_OWN_PR_COMMENT",
                                            "createdAt": "2026-12-06T01:00:00Z",
                                            "updatedAt": "2026-12-06T01:00:00Z",
                                            "author": {"databaseId": 1001},
                                            "userContentEdits": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                                        }
                                    ],
                                },
                            }
                        }
                    },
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

        # Case A: Foreign PR #50 with partial data + errors -> broker denies with scope_denied
        with pytest.raises(BrokerError) as exc_info:
            broker.connector_call(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                connector="github",
                action="github_read",
                repo="acme/app",
                payload={"pr_number": 50, "pr_comment_edits": True},
            )
        assert exc_info.value.code == "scope_denied"

        # Case B: Own open draft PR #54 with partial data + errors -> broker strips "data", keeps "errors"
        own_reply = broker.connector_call(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            connector="github",
            action="github_read",
            repo="acme/app",
            payload={"pr_number": 54, "pr_comment_edits": True},
        )
        assert set(own_reply.payload.keys()) == {"errors"}
        assert own_reply.payload.get("errors")
        assert "PARTIAL_OWN_PR_COMMENT" not in repr(own_reply.payload)

        own_res = connector.read_pr_comments(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            pr_number=54,
        )
        assert own_res.data["verification_ok"] is False
        assert own_res.data["items"] == []

        # Case C: Pure GraphQL outage without data -> fail-closed (not scope_denied)
        gql_mode[0] = "outage"
        outage_res = connector.read_pr_comments(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            pr_number=54,
        )
        assert outage_res.data["verification_ok"] is False
        assert outage_res.data["items"] == []


def test_idempotent_writes_serialize_concurrent_same_operation_id(tmp_path: Path) -> None:
    revoked_tokens: set[str] = set()
    mint_counter = [0]
    counts = {"issue_comment": 0, "pr_open": 0, "pr_reply": 0}
    server_lock = threading.Lock()
    stored_issue_comments: list[dict[str, Any]] = []
    stored_prs: list[dict[str, Any]] = []
    stored_pr_replies: list[dict[str, Any]] = []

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
        if method == "GET" and path == "/repos/acme/app/issues/12/comments":
            with server_lock:
                return 200, list(stored_issue_comments), {}
        if method == "POST" and path == "/repos/acme/app/issues/12/comments":
            time.sleep(0.15)
            with server_lock:
                counts["issue_comment"] += 1
                item = {
                    "id": 200 + counts["issue_comment"],
                    "body": str((body or {}).get("body") or ""),
                    "html_url": f"https://github.com/acme/app/issues/12#issuecomment-{200 + counts['issue_comment']}",
                }
                stored_issue_comments.append(item)
                return 201, item, {}
        if method == "GET" and path == "/repos/acme/app/pulls":
            with server_lock:
                return 200, list(stored_prs), {}
        if method == "POST" and path == "/repos/acme/app/pulls":
            time.sleep(0.15)
            with server_lock:
                counts["pr_open"] += 1
                pr = {
                    "number": 50 + counts["pr_open"],
                    "body": str((body or {}).get("body") or ""),
                    "html_url": f"https://github.com/acme/app/pull/{50 + counts['pr_open']}",
                    "state": "open",
                    "draft": True,
                }
                stored_prs.append(pr)
                return 201, pr, {}
        if method == "GET" and path == "/repos/acme/app/pulls/54":
            return (
                200,
                {
                    "number": 54,
                    "state": "open",
                    "draft": True,
                    "user": {"id": 777001},
                    "head": {"ref": "atlas/juno/54-fix"},
                },
                {},
            )
        if method == "GET" and path == "/repos/acme/app/issues/54/comments":
            with server_lock:
                return 200, list(stored_pr_replies), {}
        if method == "POST" and path == "/repos/acme/app/issues/54/comments":
            time.sleep(0.15)
            with server_lock:
                counts["pr_reply"] += 1
                item = {
                    "id": 300 + counts["pr_reply"],
                    "body": str((body or {}).get("body") or ""),
                    "html_url": f"https://github.com/acme/app/pull/54#issuecomment-{300 + counts['pr_reply']}",
                }
                stored_pr_replies.append(item)
                return 201, item, {}
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        fx = _setup_broker(tmp_path, api_base=api_base)
        ledger_path = fx["owner_ctrl"] / "op-ledger.json"
        conn_a = GitHubConnector(
            hire_spec=fx["hire_spec"],
            broker=fx["broker"],
            op_ledger=OperationLedgerStore(ledger_path),
        )
        conn_b = GitHubConnector(
            hire_spec=fx["hire_spec"],
            broker=fx["broker"],
            op_ledger=OperationLedgerStore(ledger_path),
        )

        def _run_concurrent(fn_a: Any, fn_b: Any) -> tuple[Any, Any]:
            barrier = threading.Barrier(2)
            out: list[Any] = [None, None]
            errs: list[BaseException | None] = [None, None]

            def _worker(idx: int, fn: Any) -> None:
                try:
                    barrier.wait(timeout=2.0)
                    out[idx] = fn()
                except BaseException as exc:  # noqa: BLE001
                    errs[idx] = exc

            t1 = threading.Thread(target=_worker, args=(0, fn_a))
            t2 = threading.Thread(target=_worker, args=(1, fn_b))
            t1.start()
            t2.start()
            t1.join(timeout=10.0)
            t2.join(timeout=10.0)
            assert errs == [None, None], f"worker errors: {errs}"
            return out[0], out[1]

        # 1) comment_issue concurrency
        c1, c2 = _run_concurrent(
            lambda: conn_a.comment_issue(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                issue_number=12,
                body="Investigating",
                operation_id="op_conc_comment",
            ),
            lambda: conn_b.comment_issue(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                issue_number=12,
                body="Investigating",
                operation_id="op_conc_comment",
            ),
        )
        assert c1.ok and c2.ok
        assert counts["issue_comment"] == 1
        assert str(c1.data["id"]) == str(c2.data["id"]) == "201"
        assert sorted([bool(c1.data.get("reconciled")), bool(c2.data.get("reconciled"))]) == [False, True]

        # 2) open_draft_pr concurrency
        p1, p2 = _run_concurrent(
            lambda: conn_a.open_draft_pr(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                head="atlas/juno/12-fix",
                base="main",
                title="Fix 12",
                body="Summary",
                issue_number=12,
                operation_id="op_conc_pr",
            ),
            lambda: conn_b.open_draft_pr(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                head="atlas/juno/12-fix",
                base="main",
                title="Fix 12",
                body="Summary",
                issue_number=12,
                operation_id="op_conc_pr",
            ),
        )
        assert p1.ok and p2.ok
        assert counts["pr_open"] == 1
        assert int(p1.data["number"]) == int(p2.data["number"]) == 51
        assert sorted([bool(p1.data.get("reconciled")), bool(p2.data.get("reconciled"))]) == [False, True]

        # 3) reply_pr_comment concurrency
        r1, r2 = _run_concurrent(
            lambda: conn_a.reply_pr_comment(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                pr_number=54,
                body="Addressed",
                operation_id="op_conc_reply",
            ),
            lambda: conn_b.reply_pr_comment(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                pr_number=54,
                body="Addressed",
                operation_id="op_conc_reply",
            ),
        )
        assert r1.ok and r2.ok
        assert counts["pr_reply"] == 1
        assert str(r1.data["id"]) == str(r2.data["id"]) == "301"
        assert sorted([bool(r1.data.get("reconciled")), bool(r2.data.get("reconciled"))]) == [False, True]

        # 4) Cross-process operation_lock wait & reconcile without duplicate POST
        src_root = Path(__file__).resolve().parents[1] / "src"
        child_code = (
            "import sys, time\n"
            f"sys.path.insert(0, {str(src_root)!r})\n"
            "from atlas.connectors.base import OperationIdempotencyRecord\n"
            "from atlas.connectors.github.client import OperationLedgerStore\n"
            f"store = OperationLedgerStore({str(ledger_path)!r})\n"
            "with store.operation_lock('op_xproc_comment'):\n"
            "    print('LOCKED', flush=True)\n"
            "    time.sleep(0.2)\n"
            "    store.put(OperationIdempotencyRecord(\n"
            "        operation_id='op_xproc_comment',\n"
            "        connector='github',\n"
            "        action='github_comment',\n"
            "        repo='acme/app',\n"
            "        task_id='task_42',\n"
            "        status='completed',\n"
            "        remote_id='299',\n"
            "        remote_url='https://github.com/acme/app/issues/12#issuecomment-299',\n"
            "        recorded_at=12345,\n"
            "    ))\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", child_code],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
        )
        try:
            assert proc.stdout is not None
            ready = proc.stdout.readline().strip()
            assert ready == "LOCKED", f"child stderr={proc.stderr.read() if proc.stderr else ''}"
            t_start = time.monotonic()
            res = conn_a.comment_issue(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                issue_number=12,
                body="Done across processes",
                operation_id="op_xproc_comment",
            )
            elapsed = time.monotonic() - t_start
            assert proc.wait(timeout=5.0) == 0
        finally:
            if proc.poll() is None:
                proc.kill()

        assert elapsed >= 0.15
        assert res.data.get("reconciled") is True
        assert str(res.data.get("id")) == "299"
        assert counts["issue_comment"] == 1


def test_provisioning_uses_separate_admin_client_for_classic_protection_and_rulesets() -> None:
    hire = _make_hire_spec(targets=("acme/app",))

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
            if auth != "Bearer emp_app_jwt":
                return 401, {"message": "Expected employee App JWT"}, {}
            return (
                200,
                {
                    "id": 12345,
                    "permissions": {
                        "contents": "write",
                        "issues": "write",
                        "pull_requests": "write",
                        "metadata": "read",
                    },
                },
                {},
            )
        if method == "GET" and path == "/installation/repositories":
            if auth != "Bearer emp_inst_tok":
                return 401, {"message": "Expected employee installation token"}, {}
            return 200, {"repositories": [{"full_name": "acme/app"}]}, {}
        if method == "GET" and path == "/repos/acme/app":
            if auth != "Bearer emp_inst_tok":
                return 401, {"message": "Expected employee installation token"}, {}
            return 200, {"full_name": "acme/app", "default_branch": "main"}, {}
        if method == "GET" and path == "/repos/acme/app/branches/main/protection":
            if auth != "Bearer owner_admin_tok":
                return 403, {"message": "Resource not accessible by integration"}, {}
            return (
                200,
                {
                    "required_pull_request_reviews": {"required_approving_review_count": 1},
                    "allow_force_pushes": {"enabled": False},
                },
                {},
            )
        if method == "GET" and path == "/repos/acme/app/rules/branches/main":
            # Classic-protected repo with no ruleset covering main
            return 200, [], {}
        if method == "GET" and path == "/repos/acme/app/rulesets":
            if auth != "Bearer owner_admin_tok":
                return 403, {"message": "Resource not accessible by integration"}, {}
            return 200, [{"id": 701, "target": "branch", "enforcement": "active"}], {}
        if method == "GET" and path == "/repos/acme/app/rulesets/701":
            if auth != "Bearer owner_admin_tok":
                return 403, {"message": "Resource not accessible by integration"}, {}
            return (
                200,
                {
                    "id": 701,
                    "target": "branch",
                    "enforcement": "active",
                    "conditions": {"ref_name": {"include": ["refs/heads/atlas/juno/**"], "exclude": []}},
                    "rules": [{"type": "creation"}, {"type": "update"}, {"type": "non_fast_forward"}],
                    "bypass_actors": [{"actor_type": "Integration", "actor_id": 12345, "bypass_mode": "always"}],
                },
                {},
            )
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        emp_client = HttpGitHubIntakeClient(
            api_base=api_base,
            app_token_provider=lambda: "emp_app_jwt",
            token_provider=lambda _r: "emp_inst_tok",
        )
        admin_client = HttpGitHubIntakeClient(
            api_base=api_base,
            token_provider=lambda _r: "owner_admin_tok",
        )

        # Without admin_client, employee App's 403 on classic protection fails closed explicitly.
        with pytest.raises(GitHubProvisioningError, match="403|admin_client"):
            verify_github_provisioning(hire_spec=hire, client=emp_client)

        # With owner-side admin_client, classic protection + rulesets succeed while /app + /installation use emp_client.
        report = verify_github_provisioning(hire_spec=hire, client=emp_client, admin_client=admin_client)
        assert report["ok"] is True
        assert report["used_admin_client"] is True
        assert report["verified_branches"]["acme/app"] == ["main"]
        assert report["verified_employee_branch_rulesets"]["acme/app"] == 701
