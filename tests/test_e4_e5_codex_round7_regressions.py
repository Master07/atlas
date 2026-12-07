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
from urllib.parse import parse_qs, urlparse

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from atlas import audit as audit_mod
from atlas.broker.broker import BrokerError, EmployeeBrokerContext, OwnerKeyBroker
from atlas.broker.leases import InMemoryKekStore, LeaseStore, UrllibRevocationHttpClient
from atlas.broker.task_starts import TaskStartsStore
from atlas.config import Settings
from atlas.connectors.base import ConnectorError
from atlas.connectors.github.client import GitHubConnector, OperationLedgerStore
from atlas.employees.cli_ops import _employee_paths, emp_hire
from atlas.employees.daily_summary import build_employee_daily_summary
from atlas.employees.hire import load_and_verify_hire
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
        allowed_actions=("github_read",),
    )
    return {
        "broker": broker,
        "hire_spec": hire_spec,
        "lifecycle_gen": lifecycle_gen,
        "owner_ctrl": owner_ctrl,
    }


def test_read_issue_verifies_author_renamers_graphql_edits_and_filters_comments(tmp_path: Path) -> None:
    revoked_tokens: set[str] = set()
    mint_counter = [0]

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
        if method == "GET" and path.startswith("/repos/acme/app/issues/") and path.endswith("/events"):
            num = int(path.split("/")[-2])
            if num == 12:
                return (
                    200,
                    [{"id": 500, "event": "renamed", "actor": {"id": 9999}}],
                    {},
                )
            if num == 14:
                return (
                    200,
                    [{"id": 501, "event": "renamed", "actor": {"id": 1002}}],
                    {},
                )
            return 200, [], {}
        if method == "GET" and path.startswith("/repos/acme/app/issues/"):
            num = int(path.rsplit("/", 1)[-1])
            return (
                200,
                {
                    "number": num,
                    "title": f"REST title {num}",
                    "body": "INJECTED_POST_INTAKE_EDIT",
                    "user": {"id": 1001},
                },
                {},
            )
        if method == "POST" and path == "/graphql":
            num = int(((body or {}).get("variables") or {}).get("number") or 0)
            if num == 10:
                return (
                    200,
                    {
                        "data": {
                            "repository": {
                                "issue": {
                                    "number": 10,
                                    "title": "Edited by outsider",
                                    "body": "INJECTED_POST_INTAKE_EDIT",
                                    "updatedAt": "2026-12-06T01:00:00Z",
                                    "author": {"databaseId": 1001},
                                    "userContentEdits": {
                                        "pageInfo": {"hasNextPage": False},
                                        "nodes": [{"editor": {"databaseId": 9999}}],
                                    },
                                    "comments": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []},
                                }
                            }
                        }
                    },
                    {},
                )
            if num == 11:
                return (
                    200,
                    {
                        "data": {
                            "repository": {
                                "issue": {
                                    "number": 11,
                                    "title": "Unlisted author",
                                    "body": "UNLISTED_AUTHOR_BODY",
                                    "updatedAt": "2026-12-06T01:00:00Z",
                                    "author": {"databaseId": 9999},
                                    "userContentEdits": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                                    "comments": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []},
                                }
                            }
                        }
                    },
                    {},
                )
            if num == 12:
                return (
                    200,
                    {
                        "data": {
                            "repository": {
                                "issue": {
                                    "number": 12,
                                    "title": "INJECTED_RENAMED_TITLE",
                                    "body": "Safe body",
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
            if num == 13:
                return (
                    200,
                    {
                        "errors": [{"message": "nested edit error"}],
                        "data": {
                            "repository": {
                                "issue": {
                                    "number": 13,
                                    "title": "LEAK_PARTIAL_TITLE",
                                    "body": "LEAK_PARTIAL_BODY",
                                    "updatedAt": "2026-12-06T01:00:00Z",
                                    "author": {"databaseId": 1001},
                                    "userContentEdits": None,
                                    "comments": {"pageInfo": {"hasNextPage": False, "endCursor": None}, "nodes": []},
                                }
                            }
                        },
                    },
                    {},
                )
            if num == 14:
                return (
                    200,
                    {
                        "data": {
                            "repository": {
                                "issue": {
                                    "number": 14,
                                    "title": "Verified GraphQL title",
                                    "body": "Verified GraphQL body",
                                    "updatedAt": "2026-12-06T01:05:00Z",
                                    "author": {"databaseId": 1001},
                                    "userContentEdits": {
                                        "pageInfo": {"hasNextPage": False},
                                        "nodes": [{"editor": {"databaseId": 1001}}],
                                    },
                                    "comments": {
                                        "pageInfo": {"hasNextPage": False, "endCursor": None},
                                        "nodes": [
                                            {
                                                "databaseId": 201,
                                                "body": "Safe listed comment",
                                                "createdAt": "2026-12-06T01:01:00Z",
                                                "updatedAt": "2026-12-06T01:01:00Z",
                                                "author": {"databaseId": 1002},
                                                "userContentEdits": {
                                                    "pageInfo": {"hasNextPage": False},
                                                    "nodes": [{"editor": {"databaseId": 1002}}],
                                                },
                                            },
                                            {
                                                "databaseId": 202,
                                                "body": "UNLISTED_COMMENT_AUTHOR",
                                                "createdAt": "2026-12-06T01:02:00Z",
                                                "updatedAt": "2026-12-06T01:02:00Z",
                                                "author": {"databaseId": 9999},
                                                "userContentEdits": {"pageInfo": {"hasNextPage": False}, "nodes": []},
                                            },
                                            {
                                                "databaseId": 203,
                                                "body": "UNLISTED_COMMENT_EDITOR",
                                                "createdAt": "2026-12-06T01:03:00Z",
                                                "updatedAt": "2026-12-06T01:03:00Z",
                                                "author": {"databaseId": 1001},
                                                "userContentEdits": {
                                                    "pageInfo": {"hasNextPage": False},
                                                    "nodes": [{"editor": {"databaseId": 8888}}],
                                                },
                                            },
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

        # Case A: Post-intake unlisted edit -> must be refused (never return injected body)
        with pytest.raises(ScopeDeniedError):
            connector.read_issue(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                issue_number=10,
            )

        # Case B: Unlisted issue author -> refused
        with pytest.raises(ScopeDeniedError):
            connector.read_issue(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                issue_number=11,
            )

        # Case C: Unlisted issue renamer -> refused
        with pytest.raises(ScopeDeniedError):
            connector.read_issue(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                issue_number=12,
            )

        # Case D: Partial GraphQL response with errors strips data at broker AND fails closed in connector
        partial_reply = broker.connector_call(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            connector="github",
            action="github_read",
            repo="acme/app",
            payload={"issue_number": 13, "issue_edits": True},
        )
        assert set(partial_reply.payload.keys()) == {"errors"}
        assert "LEAK_PARTIAL" not in repr(partial_reply.payload)

        with pytest.raises(ConnectorError) as err_13:
            connector.read_issue(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                issue_number=13,
            )
        assert err_13.value.code == "unverifiable_issue_history"

        # Case E: Clean issue returns GraphQL-verified body/title and strips unlisted/edited comments
        ok_res = connector.read_issue(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            issue_number=14,
        )
        assert ok_res.ok is True
        assert ok_res.data["verification_ok"] is True
        assert ok_res.data["title"] == "Verified GraphQL title"
        assert ok_res.data["body"] == "Verified GraphQL body"
        assert [c["id"] for c in ok_res.data["comments"]] == [201]
        assert len(ok_res.data["omitted_comments"]) == 2
        dumped = json.dumps(ok_res.data)
        assert "UNLISTED_COMMENT_AUTHOR" not in dumped
        assert "UNLISTED_COMMENT_EDITOR" not in dumped


def test_daily_summary_counts_production_audit_write_verdict_deny_records_by_session(tmp_path: Path) -> None:
    now = int(time.time())
    base_dir = tmp_path / "atlas"
    (base_dir / "trust").mkdir(parents=True, exist_ok=True)
    ks = InMemoryKeyStore()
    pub = generate_owner_ed25519_key(ks, base_dir / "trust" / "owner-keys.json")

    hired_juno = emp_hire(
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
    hired_hera = emp_hire(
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

    juno_id = str(hired_juno["employee_id"])
    hera_id = str(hired_hera["employee_id"])

    task_starts = TaskStartsStore(juno_paths["owner_control"] / "task-starts.db")
    task_starts.approve_task(
        task_id="t_j1",
        employee_id=juno_id,
        session_id="sess_j1",
        lifecycle_gen=1,
        repos=("acme/app",),
        allowed_actions=("github_read",),
        started_at=now - 1200,
    )
    task_starts.approve_task(
        task_id="t_h1",
        employee_id=hera_id,
        session_id="sess_h1",
        lifecycle_gen=1,
        repos=("acme/other",),
        allowed_actions=("github_read",),
        started_at=now - 1200,
    )

    audit_settings = Settings(state_dir=juno_paths["owner_control"])
    # Production Agent audit.write records: verdict="deny"/"allow", session_id=..., no employee_id/decision/allowed
    audit_mod.write(
        audit_settings,
        {
            "ts": float(now - 300),
            "session_id": "sess_j1",
            "surface": "employee",
            "tool": "fs_write",
            "verdict": "deny",
            "reason": "protected path blocked",
            "approval": None,
        },
        {"path": "/etc/passwd"},
    )
    audit_mod.write(
        audit_settings,
        {
            "ts": float(now - 250),
            "session_id": "sess_j1",
            "surface": "employee",
            "tool": "fs_write",
            "verdict": "deny",
            "reason": "protected path blocked",
            "approval": None,
        },
        {"path": ".env"},
    )
    audit_mod.write(
        audit_settings,
        {
            "ts": float(now - 200),
            "session_id": "sess_j1",
            "surface": "employee",
            "tool": "gh_push_branch",
            "verdict": "deny",
            "reason": "outside scope target",
            "approval": None,
        },
        {"repo": "other/secret"},
    )
    audit_mod.write(
        audit_settings,
        {
            "ts": float(now - 150),
            "session_id": "sess_j1",
            "surface": "employee",
            "tool": "fs_read",
            "verdict": "allow",
            "reason": "safe read",
            "approval": None,
        },
        {"path": "README.md"},
    )
    audit_mod.write(
        audit_settings,
        {
            "ts": float(now - 100),
            "session_id": "sess_h1",
            "surface": "employee",
            "tool": "fs_write",
            "verdict": "deny",
            "reason": "protected path blocked",
            "approval": None,
        },
        {"path": "/etc/passwd"},
    )

    summary = build_employee_daily_summary(
        employee="juno",
        base_dir=base_dir,
        hours=24,
        now=now,
    )
    assert summary.refusals_by_code == {
        "policy: outside": 1,
        "policy: protected": 2,
    }
