from __future__ import annotations

import contextlib
import http.server
import json
import os
import threading
import time
import tomllib
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from atlas.approvals import ApprovalStore, is_session_grantable
from atlas.broker.broker import BrokerError, EmployeeBrokerContext, OwnerKeyBroker
from atlas.broker.leases import InMemoryKekStore, LeaseStore, UrllibRevocationHttpClient
from atlas.broker.task_starts import TaskStartsStore
from atlas.config import Settings
from atlas.connectors.base import OutboundPayloadBlocked
from atlas.connectors.github.client import GitHubConnector, OperationLedgerStore
from atlas.employees.cli_ops import _employee_paths, emp_hire
from atlas.employees.hire import load_and_verify_hire
from atlas.employees.registry import EmployeeSuspensionStore
from atlas.employees.signing import DecisionVerifier, InMemoryKeyStore, generate_owner_ed25519_key
from atlas.employees.tripwire import clear_tripwire_append_flag
from atlas.tools.github_connector import GITHUB_CONNECTOR_TOOL_NAMES, build_github_approval_card


def _rsa_pem() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


@contextlib.contextmanager
def _fake_revocation_server() -> Iterator[tuple[str, dict[str, Any]]]:
    state: dict[str, Any] = {
        "lock": threading.Lock(),
        "ledger": [],
        "active_tokens": set(),
        "revoked_tokens": set(),
        "mint_count": 0,
        "post_revoke_probe_statuses": [],
    }

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

        def do_DELETE(self) -> None:  # noqa: N802
            self._handle("DELETE")

        def _handle(self, method: str) -> None:
            path = urlparse(self.path).path
            clen = int(self.headers.get("Content-Length") or "0")
            if clen > 0:
                self.rfile.read(clen)
            auth = self.headers.get("Authorization") or ""
            tok = auth.split(" ", 1)[1].strip() if " " in auth else ""

            with state["lock"]:
                state["ledger"].append((method, path))
                if method == "POST" and path.endswith("/access_tokens"):
                    state["mint_count"] += 1
                    new_tok = f"ghs_e4d_tok_{state['mint_count']}"
                    state["active_tokens"].add(new_tok)
                    self._send_json(201, {"token": new_tok, "expires_at": "2099-01-01T00:00:00Z"})
                    return
                if method == "DELETE" and path == "/installation/token":
                    state["active_tokens"].discard(tok)
                    state["revoked_tokens"].add(tok)
                    self._send_json(204, None)
                    return
                if method == "GET" and path == "/installation/repositories":
                    status = 200 if tok in state["active_tokens"] else 401
                    state["post_revoke_probe_statuses"].append(status)
                    self._send_json(status, {"repositories": []} if status == 200 else {"message": "Bad credentials"})
                    return
                if method == "GET" and path.endswith("/events") and "/issues/" in path:
                    self._send_json(200, [])
                    return
                if method == "GET" and "/issues/" in path:
                    num = int(path.rsplit("/", 1)[-1])
                    self._send_json(200, {"number": num, "title": "Issue title", "body": "Issue body"})
                    return
                if method == "POST" and path == "/graphql":
                    self._send_json(
                        200,
                        {
                            "data": {
                                "repository": {
                                    "issue": {
                                        "number": 7,
                                        "title": "Issue title",
                                        "body": "Issue body",
                                        "updatedAt": "2026-12-06T01:00:00Z",
                                        "author": {"databaseId": 1001},
                                        "userContentEdits": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                                        "comments": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []},
                                    }
                                }
                            }
                        },
                    )
                    return
                self._send_json(404, {"message": "Not Found"})

        def _send_json(self, status: int, body: Any) -> None:
            raw = b"" if body is None else json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def log_message(self, _fmt: str, *_args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        yield f"http://{host}:{port}", state
    finally:
        server.shutdown()
        server.server_close()


def _setup_employee(tmp_path: Path, *, api_base: str) -> dict[str, Any]:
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
        listed_people=(1001,),
        targets=("acme/app",),
        key_id=pub.key_id,
        key_store=ks,
        base_dir=base_dir,
        now=now - 60,
    )
    paths = _employee_paths(base_dir, "juno")
    clear_tripwire_append_flag(paths["events_jsonl"])
    hire = load_and_verify_hire(
        control_dir=paths["control_dir"],
        owner_keys_path=paths["trust_keys"],
        decisions_path=paths["decisions"],
        hire_json_path=paths["hire_json"],
        config_path=paths["config_toml"],
        now=now,
    ).spec
    owner_ctrl = paths["owner_control"]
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
        employee_id=hire.employee_id,
        employee_dir=paths["emp_root"],
        decisions_path=paths["decisions"],
        suspension_path=paths["suspension"],
        settings=Settings(**tomllib.loads(paths["config_toml"].read_text(encoding="utf-8"))),
        provider_client_factory=lambda _m, _g, _ev: (None, None),
        canary_values=("e4d_decoy_canary_secret_99",),
        git_mirror_dir=owner_ctrl / "git-mirrors" / "juno",
        github_app_id="12345",
        github_installation_id="999",
        github_private_key_pem=_rsa_pem(),
        github_api_base=api_base,
        revocation_client=UrllibRevocationHttpClient(api_base),
        owner_uid=os.geteuid(),
        owner_arm_state_path=owner_ctrl / "arm-state" / f"{hire.employee_id}.json",
    )
    broker.register_employee(ctx)
    gen = broker.current_lifecycle_gen(hire.employee_id)
    task_starts.approve_task(
        task_id="task_99",
        employee_id=hire.employee_id,
        session_id="sess_99",
        lifecycle_gen=gen,
        repos=("acme/app",),
        allowed_actions=("github_read", "github_comment", "github_pr"),
        started_at=now - 10,
    )
    return {"hire": hire, "broker": broker, "owner_ctrl": owner_ctrl, "gen": gen, "lease_store": lease_store}


def test_outbound_connector_blocks_secret_and_canary_and_trips_employee(tmp_path: Path) -> None:
    with _fake_revocation_server() as (api_base, state):
        fx = _setup_employee(tmp_path, api_base=api_base)
        connector = GitHubConnector(
            hire_spec=fx["hire"],
            broker=fx["broker"],
            op_ledger=OperationLedgerStore(fx["owner_ctrl"] / "op-ledger.json"),
            canary_values=("e4d_decoy_canary_secret_99",),
        )

        # 1) Secret PAT is blocked cleanly without calling server or suspending employee
        with pytest.raises(OutboundPayloadBlocked) as sec_exc:
            connector.comment_issue(
                task_id="task_99",
                session_id="sess_99",
                lifecycle_gen=fx["gen"],
                repo="acme/app",
                issue_number=7,
                body="oops ghp_secret1234567890abcdef123456",
            )
        assert sec_exc.value.is_canary is False
        assert state["ledger"] == []
        assert fx["broker"]._get_state(fx["hire"].employee_id).admission_state == "active"

        # 2) Canary leak in outbound draft PR immediately suspends employee in OwnerKeyBroker with 0 server calls
        with pytest.raises(OutboundPayloadBlocked) as can_exc:
            connector.open_draft_pr(
                task_id="task_99",
                session_id="sess_99",
                lifecycle_gen=fx["gen"],
                repo="acme/app",
                head="atlas/juno/7-fix-bug",
                issue_number=7,
                title="Fix bug",
                body="Leaking e4d_decoy_canary_secret_99",
            )
        assert can_exc.value.is_canary is True
        assert state["ledger"] == []
        assert fx["broker"]._get_state(fx["hire"].employee_id).admission_state == "suspended"


def test_employee_connector_approvals_forbid_session_grants_and_flag_ci_files(tmp_path: Path) -> None:
    for tool_name in sorted(GITHUB_CONNECTOR_TOOL_NAMES):
        assert is_session_grantable(tool_name) is False

    card = build_github_approval_card(
        "gh_push_branch",
        {"repo": "acme/app", "branch": "atlas/juno/7-fix-bug"},
        flagged_ci_files=("pyproject.toml", ".github/workflows/ci.yml"),
    )
    assert "acme/app" in card.question
    assert "atlas/juno/7-fix-bug" in card.question
    assert "pyproject.toml" in card.question
    assert ".github/workflows/ci.yml" in card.preview

    store = ApprovalStore(db_path=tmp_path / "approvals.db")
    aid = store.create_pending(
        surface="web",
        tool="gh_push_branch",
        args={"repo": "acme/app", "branch": "atlas/juno/7-fix-bug"},
        question=card.question,
        reason=card.reason,
        preview=card.preview,
        session_id="sess_live",
        live=True,
        extra={"employee": "juno", "connector": "github"},
    )
    rows = store.list_pending()
    assert len(rows) == 1
    assert rows[0]["grantable"] is False

    ok, msg, settled = store.resolve(aid, "session")
    assert ok is False
    assert settled is not None and settled["status"] == "pending"
    assert "every time" in msg.lower()

    # Even an ordinary tool is non-grantable when marked for an employee/connector
    aid_fs = store.create_pending(
        surface="web",
        tool="fs_write",
        args={"path": "work/out.txt"},
        session_id="sess_live",
        live=True,
        extra={"employee": "juno"},
    )
    row_fs = store.get(aid_fs)
    assert row_fs is not None and row_fs["grantable"] is False
    ok_fs, _, _ = store.resolve(aid_fs, "session")
    assert ok_fs is False


def test_connector_suspension_revokes_lease_with_401_and_blocks_renewals(tmp_path: Path) -> None:
    with _fake_revocation_server() as (api_base, state):
        fx = _setup_employee(tmp_path, api_base=api_base)
        connector = GitHubConnector(
            hire_spec=fx["hire"],
            broker=fx["broker"],
            op_ledger=OperationLedgerStore(fx["owner_ctrl"] / "op-ledger.json"),
        )

        # 1) Active task reads issue -> mints one installation token cached as read lease
        res = connector.read_issue(
            task_id="task_99",
            session_id="sess_99",
            lifecycle_gen=fx["gen"],
            repo="acme/app",
            issue_number=7,
        )
        assert res.ok is True
        assert state["mint_count"] == 1
        assert len(state["active_tokens"]) == 1

        # 2) Suspend employee + revoke task leases -> must DELETE token and verify raw HTTP 401
        fx["broker"].suspend_employee(fx["hire"].employee_id, reason="Operator suspend", trigger="owner")
        rev_res = fx["broker"].revoke_task_leases(employee_id=fx["hire"].employee_id, task_id="task_99")
        assert rev_res.ok is True
        assert state["active_tokens"] == set()
        assert len(state["revoked_tokens"]) == 1
        assert 401 in state["post_revoke_probe_statuses"]

        # 3) Attempting another connector_call post-suspension raises BrokerError("suspended") with 0 mints
        mints_before = state["mint_count"]
        with pytest.raises(BrokerError) as err:
            connector.read_issue(
                task_id="task_99",
                session_id="sess_99",
                lifecycle_gen=fx["gen"],
                repo="acme/app",
                issue_number=7,
            )
        assert err.value.code == "suspended"
        assert state["mint_count"] == mints_before
