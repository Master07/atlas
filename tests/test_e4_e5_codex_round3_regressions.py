from __future__ import annotations

import contextlib
import http.server
import json
import os
import subprocess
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
from atlas.connectors.base import create_connector_task
from atlas.connectors.github.client import BranchProvenanceError, GitHubConnector, OperationLedgerStore
from atlas.connectors.github.intake import (
    GitHubVerifiedIntake,
    HttpGitHubIntakeClient,
    IntakeCursorStore,
)
from atlas.connectors.github.provisioning import GitHubProvisioningError, verify_github_provisioning
from atlas.employees.cli_ops import _employee_paths, emp_hire
from atlas.employees.git_safety import create_outbound_bundle
from atlas.employees.hire import HireSpec, ModelPriceSpec, load_and_verify_hire
from atlas.employees.registry import EmployeeSuspensionStore
from atlas.employees.signing import DecisionVerifier, InMemoryKeyStore, generate_owner_ed25519_key
from atlas.employees.tripwire import clear_tripwire_append_flag
from atlas.tasks.store import TaskStore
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


def test_gh_push_branch_verifies_existing_remote_branch_provenance_automatically(tmp_path: Path) -> None:
    revoked_tokens: set[str] = set()
    mint_counter = [0]
    push_calls: list[list[str]] = []
    remote_mode = ["third_party_commit"]
    branch_head_sha = ["b" * 40]

    def _route(
        method: str,
        path: str,
        _qs: dict[str, list[str]],
        _body: Any,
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
        if method == "GET" and path == "/repos/acme/app":
            return 200, {"full_name": "acme/app", "default_branch": "main"}, {}
        if method == "GET" and path == "/repos/acme/app/branches/atlas%2Fjuno%2F12-fix":
            if remote_mode[0] == "missing":
                return 404, {"message": "Branch not found"}, {}
            return 200, {"name": "atlas/juno/12-fix", "commit": {"sha": branch_head_sha[0]}}, {}
        if method == "GET" and "/compare/" in path:
            if remote_mode[0] == "third_party_commit":
                return (
                    200,
                    {
                        "ahead_by": 1,
                        "total_commits": 1,
                        "commits": [{"sha": "b" * 40, "author": {"id": 9999}, "committer": {"id": 9999}}],
                    },
                    {},
                )
            return (
                200,
                {
                    "ahead_by": 1,
                    "total_commits": 1,
                    "commits": [{"sha": branch_head_sha[0], "author": {"id": 777001}, "committer": {"id": 777001}}],
                },
                {},
            )
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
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

        # Create real bare origin + owner mirror + outbound bundle for task_42
        env_git = {
            "PATH": "/usr/bin:/bin",
            "GIT_AUTHOR_NAME": "Juno",
            "GIT_AUTHOR_EMAIL": "juno@example.com",
            "GIT_COMMITTER_NAME": "Juno",
            "GIT_COMMITTER_EMAIL": "juno@example.com",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
        }
        bare = tmp_path / "origin.git"
        task_work = paths["emp_root"] / "work" / "tasks" / "task_42"
        mirror_dir = owner_ctrl / "git-mirrors" / "juno" / "acme" / "app"
        mirror_dir.parent.mkdir(parents=True, exist_ok=True)
        task_work.mkdir(parents=True, exist_ok=True)
        subprocess.run(["/usr/bin/git", "init", "--bare", "-q", str(bare)], check=True, env=env_git)
        subprocess.run(["/usr/bin/git", "init", "-q", str(task_work)], check=True, env=env_git)
        (task_work / "a.txt").write_text("base\n", encoding="utf-8")
        subprocess.run(["/usr/bin/git", "add", "a.txt"], cwd=task_work, check=True, env=env_git)
        subprocess.run(["/usr/bin/git", "commit", "-q", "-m", "base"], cwd=task_work, check=True, env=env_git)
        subprocess.run(["/usr/bin/git", "push", "-q", str(bare), "HEAD:refs/heads/main"], cwd=task_work, check=True, env=env_git)
        subprocess.run(["/usr/bin/git", "-C", str(bare), "symbolic-ref", "HEAD", "refs/heads/main"], check=True, env=env_git)
        base_sha = subprocess.check_output(["/usr/bin/git", "rev-parse", "HEAD"], cwd=task_work, text=True, encoding="utf-8", env=env_git).strip()
        subprocess.run(["/usr/bin/git", "clone", "-q", str(bare), str(mirror_dir)], check=True, env=env_git)
        subprocess.run(
            ["/usr/bin/git", "-C", str(mirror_dir), "remote", "set-url", "origin", "https://github.com/acme/app.git"],
            check=True,
            env=env_git,
        )
        subprocess.run(["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/12-fix"], cwd=task_work, check=True, env=env_git)
        (task_work / "fix.txt").write_text("fix\n", encoding="utf-8")
        subprocess.run(["/usr/bin/git", "add", "fix.txt"], cwd=task_work, check=True, env=env_git)
        subprocess.run(["/usr/bin/git", "commit", "-q", "-m", "fix"], cwd=task_work, check=True, env=env_git)
        b_path, b_sha = create_outbound_bundle(task_work, task_id="task_42", base_sha=base_sha, branch="atlas/juno/12-fix")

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
            git_push_runner=lambda _mir, argv, _env, _ev: (push_calls.append(argv) or (0, "")),
            owner_uid=os.geteuid(),
            owner_arm_state_path=owner_ctrl / "arm-state" / f"{hire_spec.employee_id}.json",
            github_actor_id=777001,
        )
        broker.register_employee(ctx)
        gen = broker.current_lifecycle_gen(hire_spec.employee_id)
        task_starts.approve_task(
            task_id="task_42",
            employee_id=hire_spec.employee_id,
            session_id="sess_42",
            lifecycle_gen=gen,
            repos=("acme/app",),
            allowed_actions=("github_read", "git_push"),
        )

        ledger = OperationLedgerStore(owner_ctrl / "op-ledger.json")
        connector = GitHubConnector(hire_spec=hire_spec, broker=broker, op_ledger=ledger)
        tools = {t.name: t for t in create_github_tool_specs(connector, task_id="task_42", session_id="sess_42", lifecycle_gen=gen)}

        # Case A: Tool-driven push to existing branch with third-party commit fails BEFORE pushing
        remote_mode[0] = "third_party_commit"
        with pytest.raises(BranchProvenanceError):
            tools["gh_push_branch"].func(
                repo="acme/app",
                branch="atlas/juno/12-fix",
                bundle_path=str(b_path),
                bundle_sha256=b_sha,
            )
        assert push_calls == []

        # Case B: Clean new branch succeeds and records owner tip SHA
        remote_mode[0] = "missing"
        ok_res = tools["gh_push_branch"].func(
            repo="acme/app",
            branch="atlas/juno/12-fix",
            bundle_path=str(b_path),
            bundle_sha256=b_sha,
        )
        assert len(push_calls) == 1 and "tip_sha" in ok_res
        tip_rec = ledger.get("branch_tip:acme/app:atlas/juno/12-fix")
        assert tip_rec is not None and len(tip_rec.remote_id) == 40

        # Case C: Remote tip diverged from owner-recorded tip (even with 777001 commit) -> blocked
        remote_mode[0] = "employee_only"
        branch_head_sha[0] = "c" * 40
        with pytest.raises(BranchProvenanceError, match="diverged"):
            tools["gh_push_branch"].func(
                repo="acme/app",
                branch="atlas/juno/12-fix",
                bundle_path=str(b_path),
                bundle_sha256=b_sha,
            )
        assert len(push_calls) == 1


def test_intake_rejects_issue_renamed_by_unlisted_actor(tmp_path: Path) -> None:
    hire = _make_hire_spec(targets=("acme/app",), listed_people=(1001, 1002))
    audits: list[dict[str, Any]] = []
    renamer_id: list[int | None] = [9999]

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
                        "id": 9045,
                        "number": 45,
                        "title": "INJECTED TITLE BY UNLISTED COLLABORATOR",
                        "body": "Clean body",
                        "user": {"id": 1001},
                        "updated_at": "2026-12-06T02:00:00Z",
                        "labels": [{"name": "atlas-juno"}],
                    }
                ],
                {},
            )
        if method == "GET" and path == "/repos/acme/app/issues/45/events":
            actor_obj = {"id": renamer_id[0]} if renamer_id[0] is not None else None
            return (
                200,
                [
                    {
                        "id": "evt-label-45",
                        "event": "labeled",
                        "label": {"name": "atlas-juno"},
                        "actor": {"id": 1002},
                        "created_at": "2026-12-06T01:00:00Z",
                    },
                    {
                        "id": "evt-rename-45",
                        "event": "renamed",
                        "actor": actor_obj,
                        "rename": {"from": "Original safe title", "to": "INJECTED TITLE BY UNLISTED COLLABORATOR"},
                        "created_at": "2026-12-06T01:30:00Z",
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
                                "title": "INJECTED TITLE BY UNLISTED COLLABORATOR",
                                "body": "Clean body",
                                "updatedAt": "2026-12-06T02:00:00Z",
                                "author": {"databaseId": 1001},
                                "userContentEdits": {"pageInfo": {"hasNextPage": False}, "nodes": []},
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
        intake = GitHubVerifiedIntake(
            hire_spec=hire,
            client=client,
            cursor_store=IntakeCursorStore(tmp_path / "cursor.json"),
            audit_callback=audits.append,
        )
        assert intake.poll_repo("acme/app", now=1000) == []
        assert any(a["event"] == "unlisted_issue_renamer_denied" for a in audits)

        audits.clear()
        renamer_id[0] = None
        assert intake.poll_repo("acme/app", now=1005) == []
        assert any(a["event"] == "unlisted_issue_renamer_denied" for a in audits)

        renamer_id[0] = 1002
        accepted = intake.poll_repo("acme/app", now=1010)
        assert len(accepted) == 1
        assert 1002 in accepted[0].verified_actor_ids


def test_create_connector_task_is_idempotent_across_crash_replay(tmp_path: Path) -> None:
    hire = _make_hire_spec(targets=("acme/app",), listed_people=(1001, 1002))
    cursor_path = tmp_path / "control" / "cursor.json"
    task_settings = Settings(state_dir=tmp_path / "state", workspace=tmp_path)
    (tmp_path / "state").mkdir(parents=True, exist_ok=True)
    store = TaskStore(task_settings)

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
                        "title": "Crash after task propose",
                        "body": "Body",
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
                [{"id": "evt-12", "event": "labeled", "label": {"name": "atlas-juno"}, "actor": {"id": 1002}}],
                {},
            )
        if method == "POST" and path == "/graphql":
            return (
                200,
                {
                    "data": {
                        "repository": {
                            "issue": {
                                "title": "Crash after task propose",
                                "body": "Body",
                                "updatedAt": "2026-12-06T01:00:00Z",
                                "author": {"databaseId": 1001},
                                "userContentEdits": {"pageInfo": {"hasNextPage": False}, "nodes": []},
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
        created_ids: list[str] = []

        def _crash_after_create(ev: Any) -> None:
            t = create_connector_task(store, ev)
            created_ids.append(t.id)
            raise RuntimeError("simulated crash before ack")

        intake1 = GitHubVerifiedIntake(hire_spec=hire, client=client, cursor_store=IntakeCursorStore(cursor_path))
        with pytest.raises(RuntimeError, match="simulated crash"):
            intake1.poll_repo("acme/app", now=1000, on_event=_crash_after_create)
        assert len(store.list()) == 1

        # Replay after restart with fresh stores must return the SAME task without creating a duplicate
        store2 = TaskStore(task_settings)
        intake2 = GitHubVerifiedIntake(hire_spec=hire, client=client, cursor_store=IntakeCursorStore(cursor_path))
        replayed = intake2.poll_repo(
            "acme/app",
            now=1010,
            on_event=lambda ev: created_ids.append(create_connector_task(store2, ev).id),
        )
        assert len(replayed) == 1
        assert len(store2.list()) == 1
        assert created_ids[0] == created_ids[1]

        intake3 = GitHubVerifiedIntake(hire_spec=hire, client=client, cursor_store=IntakeCursorStore(cursor_path))
        assert intake3.poll_repo("acme/app", now=1020) == []


def test_provisioning_requires_positive_approving_review_count() -> None:
    hire = _make_hire_spec(targets=("acme/app",))
    prot_resp: list[tuple[int, Any]] = [(200, {"required_pull_request_reviews": {"required_approving_review_count": 0}, "allow_force_pushes": {"enabled": False}})]
    rules_resp: list[Any] = [[]]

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
            return prot_resp[0][0], prot_resp[0][1], {}
        if method == "GET" and path == "/repos/acme/app/rules/branches/main":
            return 200, rules_resp[0], {}
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")

        # Classic 0 approving reviews -> denied
        with pytest.raises(GitHubProvisioningError):
            verify_github_provisioning(hire_spec=hire, client=client)

        # Ruleset without positive required_approving_review_count -> denied
        prot_resp[0] = (404, {"message": "Not Found"})
        for bad_rules in (
            [{"type": "pull_request"}, {"type": "non_fast_forward"}],
            [{"type": "pull_request", "parameters": {"required_approving_review_count": 0}}, {"type": "non_fast_forward"}],
        ):
            rules_resp[0] = bad_rules
            with pytest.raises(GitHubProvisioningError):
                verify_github_provisioning(hire_spec=hire, client=client)

        # Ruleset with >= 1 approving review -> allowed
        rules_resp[0] = [
            {"type": "pull_request", "parameters": {"required_approving_review_count": 1}},
            {"type": "non_fast_forward"},
        ]
        res = verify_github_provisioning(hire_spec=hire, client=client)
        assert res["ok"] is True
