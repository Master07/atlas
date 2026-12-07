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

from atlas.broker.broker import EmployeeBrokerContext, OwnerKeyBroker
from atlas.broker.leases import InMemoryKekStore, LeaseStore, UrllibRevocationHttpClient
from atlas.broker.task_starts import TaskStartsStore
from atlas.config import Settings
from atlas.connectors.base import OperationIdempotencyRecord
from atlas.connectors.github.client import (
    BranchProvenanceError,
    GitHubConnector,
    OperationLedgerStore,
)
from atlas.connectors.github.intake import HttpGitHubIntakeClient
from atlas.connectors.github.provisioning import (
    GitHubProvisioningError,
    verify_github_provisioning,
)
from atlas.employees.cli_ops import _employee_paths, emp_hire
from atlas.employees.git_safety import create_outbound_bundle
from atlas.employees.hire import HireSpec, ModelPriceSpec, load_and_verify_hire
from atlas.employees.registry import EmployeeSuspensionStore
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


def test_provisioning_requires_active_app_only_ruleset_on_employee_branches() -> None:
    hire = _make_hire_spec(targets=("acme/app",))
    rulesets_list: list[Any] = [[]]
    ruleset_detail: dict[int, dict[str, Any]] = {}

    def _route(
        method: str,
        path: str,
        _qs: dict[str, list[str]],
        _body: Any,
        _hdrs: dict[str, str],
        _base_url: str,
    ) -> tuple[int, Any, dict[str, str]]:
        if method == "GET" and path == "/app":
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
            return 200, {"repositories": [{"full_name": "acme/app"}]}, {}
        if method == "GET" and path == "/repos/acme/app":
            return 200, {"full_name": "acme/app", "default_branch": "main"}, {}
        if method == "GET" and path == "/repos/acme/app/branches/main/protection":
            return (
                200,
                {
                    "required_pull_request_reviews": {"required_approving_review_count": 1},
                    "allow_force_pushes": {"enabled": False},
                },
                {},
            )
        if method == "GET" and path == "/repos/acme/app/rulesets":
            return 200, rulesets_list[0], {}
        if method == "GET" and path.startswith("/repos/acme/app/rulesets/"):
            rs_id = int(path.rsplit("/", 1)[-1])
            if rs_id in ruleset_detail:
                return 200, ruleset_detail[rs_id], {}
        return 404, {"message": "Not Found"}, {}

    with _fake_http_server(_route) as api_base:
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")

        # (a) No rulesets configured at all -> fail closed
        rulesets_list[0] = []
        with pytest.raises(GitHubProvisioningError):
            verify_github_provisioning(hire_spec=hire, client=client)

        # (b) Evaluate-only enforcement -> fail closed
        rulesets_list[0] = [{"id": 701, "target": "branch", "enforcement": "evaluate"}]
        ruleset_detail[701] = {
            "id": 701,
            "target": "branch",
            "enforcement": "evaluate",
            "conditions": {"ref_name": {"include": ["refs/heads/atlas/juno/**"], "exclude": []}},
            "rules": [{"type": "creation"}, {"type": "update"}, {"type": "non_fast_forward"}],
            "bypass_actors": [{"actor_type": "Integration", "actor_id": 12345, "bypass_mode": "always"}],
        }
        with pytest.raises(GitHubProvisioningError):
            verify_github_provisioning(hire_spec=hire, client=client)

        # (c) Missing required update / creation / non_fast_forward rule -> fail closed
        rulesets_list[0] = [{"id": 701, "target": "branch", "enforcement": "active"}]
        ruleset_detail[701] = {
            "id": 701,
            "target": "branch",
            "enforcement": "active",
            "conditions": {"ref_name": {"include": ["refs/heads/atlas/juno/**"], "exclude": []}},
            "rules": [{"type": "creation"}, {"type": "non_fast_forward"}],
            "bypass_actors": [{"actor_type": "Integration", "actor_id": 12345, "bypass_mode": "always"}],
        }
        with pytest.raises(GitHubProvisioningError):
            verify_github_provisioning(hire_spec=hire, client=client)

        # (d) Non-empty ref_name exclude punching a hole under atlas/juno/** -> fail closed
        ruleset_detail[701] = {
            "id": 701,
            "target": "branch",
            "enforcement": "active",
            "conditions": {
                "ref_name": {
                    "include": ["refs/heads/atlas/juno/**"],
                    "exclude": ["refs/heads/atlas/juno/hotfix-*"],
                }
            },
            "rules": [{"type": "creation"}, {"type": "update"}, {"type": "non_fast_forward"}],
            "bypass_actors": [{"actor_type": "Integration", "actor_id": 12345, "bypass_mode": "always"}],
        }
        with pytest.raises(GitHubProvisioningError):
            verify_github_provisioning(hire_spec=hire, client=client)

        # (e) Extra non-App bypass actor, wrong Integration ID, or non-"always" bypass mode -> fail closed
        for bad_bypass in (
            [
                {"actor_type": "Integration", "actor_id": 12345, "bypass_mode": "always"},
                {"actor_type": "RepositoryRole", "actor_id": 5, "bypass_mode": "always"},
            ],
            [{"actor_type": "Integration", "actor_id": 99999, "bypass_mode": "always"}],
            [{"actor_type": "Integration", "actor_id": 12345, "bypass_mode": "pull_request"}],
        ):
            ruleset_detail[701] = {
                "id": 701,
                "target": "branch",
                "enforcement": "active",
                "conditions": {"ref_name": {"include": ["refs/heads/atlas/juno/**"], "exclude": []}},
                "rules": [{"type": "creation"}, {"type": "update"}, {"type": "non_fast_forward"}],
                "bypass_actors": bad_bypass,
            }
            with pytest.raises(GitHubProvisioningError):
                verify_github_provisioning(hire_spec=hire, client=client)

        # Positive case: summary listing + detail fetch with active App-only ruleset succeeds
        ruleset_detail[701] = {
            "id": 701,
            "target": "branch",
            "enforcement": "active",
            "conditions": {"ref_name": {"include": ["refs/heads/atlas/juno/**"], "exclude": []}},
            "rules": [{"type": "creation"}, {"type": "update"}, {"type": "non_fast_forward"}],
            "bypass_actors": [{"actor_type": "Integration", "actor_id": 12345, "bypass_mode": "always"}],
        }
        report = verify_github_provisioning(hire_spec=hire, client=client)
        assert report["ok"] is True
        assert report["verified_employee_branch_rulesets"]["acme/app"] == 701


def test_gh_push_branch_resolves_non_main_default_branch_for_repeat_push_provenance(tmp_path: Path) -> None:
    revoked_tokens: set[str] = set()
    mint_counter = [0]
    push_calls: list[list[str]] = []
    remote_mode = ["missing"]
    branch_head_sha = [""]
    compare_paths: list[str] = []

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
            return 200, {"full_name": "acme/app", "default_branch": "develop"}, {}
        if method == "GET" and path == "/repos/acme/app/branches/atlas%2Fjuno%2F12-fix":
            if remote_mode[0] == "missing":
                return 404, {"message": "Branch not found"}, {}
            return 200, {"name": "atlas/juno/12-fix", "commit": {"sha": branch_head_sha[0]}}, {}
        if method == "GET" and "/compare/" in path:
            compare_paths.append(path)
            if path.startswith("/repos/acme/app/compare/main..."):
                return 404, {"message": "Not Found"}, {}
            if path == "/repos/acme/app/compare/develop...atlas%2Fjuno%2F12-fix":
                if remote_mode[0] == "third_party_commit":
                    return (
                        200,
                        {
                            "ahead_by": 1,
                            "total_commits": 1,
                            "commits": [
                                {"sha": branch_head_sha[0], "author": {"id": 9999}, "committer": {"id": 9999}}
                            ],
                        },
                        {},
                    )
                return (
                    200,
                    {
                        "ahead_by": 1,
                        "total_commits": 1,
                        "commits": [
                            {"sha": branch_head_sha[0], "author": {"id": 777001}, "committer": {"id": 777001}}
                        ],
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
        subprocess.run(
            ["/usr/bin/git", "push", "-q", str(bare), "HEAD:refs/heads/develop"],
            cwd=task_work,
            check=True,
            env=env_git,
        )
        subprocess.run(
            ["/usr/bin/git", "-C", str(bare), "symbolic-ref", "HEAD", "refs/heads/develop"],
            check=True,
            env=env_git,
        )
        base_sha = subprocess.check_output(
            ["/usr/bin/git", "rev-parse", "HEAD"],
            cwd=task_work,
            text=True,
            encoding="utf-8",
            env=env_git,
        ).strip()
        subprocess.run(["/usr/bin/git", "clone", "-q", str(bare), str(mirror_dir)], check=True, env=env_git)
        subprocess.run(
            ["/usr/bin/git", "-C", str(mirror_dir), "remote", "set-url", "origin", "https://github.com/acme/app.git"],
            check=True,
            env=env_git,
        )
        subprocess.run(
            ["/usr/bin/git", "checkout", "-q", "-b", "atlas/juno/12-fix"],
            cwd=task_work,
            check=True,
            env=env_git,
        )
        (task_work / "fix.txt").write_text("fix 1\n", encoding="utf-8")
        subprocess.run(["/usr/bin/git", "add", "fix.txt"], cwd=task_work, check=True, env=env_git)
        subprocess.run(["/usr/bin/git", "commit", "-q", "-m", "fix 1"], cwd=task_work, check=True, env=env_git)
        b1_path, b1_sha = create_outbound_bundle(
            task_work, task_id="task_42", base_sha=base_sha, branch="atlas/juno/12-fix"
        )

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
        tools = {
            t.name: t
            for t in create_github_tool_specs(connector, task_id="task_42", session_id="sess_42", lifecycle_gen=gen)
        }

        # Push 1: remote branch does not exist yet
        res1 = tools["gh_push_branch"].func(
            repo="acme/app",
            branch="atlas/juno/12-fix",
            bundle_path=str(b1_path),
            bundle_sha256=b1_sha,
        )
        assert len(push_calls) == 1
        tip_rec = ledger.get("branch_tip:acme/app:atlas/juno/12-fix")
        assert tip_rec is not None and len(tip_rec.remote_id) == 40
        assert res1

        # Push 2: remote branch now exists with push 1 tip; repo has only `develop`, NO `main`
        remote_mode[0] = "employee_only"
        branch_head_sha[0] = tip_rec.remote_id
        (task_work / "fix2.txt").write_text("fix 2\n", encoding="utf-8")
        subprocess.run(["/usr/bin/git", "add", "fix2.txt"], cwd=task_work, check=True, env=env_git)
        subprocess.run(["/usr/bin/git", "commit", "-q", "-m", "fix 2"], cwd=task_work, check=True, env=env_git)
        b2_path, b2_sha = create_outbound_bundle(
            task_work, task_id="task_42_r2", base_sha=base_sha, branch="atlas/juno/12-fix"
        )
        tools["gh_push_branch"].func(
            repo="acme/app",
            branch="atlas/juno/12-fix",
            bundle_path=str(b2_path),
            bundle_sha256=b2_sha,
        )
        assert len(push_calls) == 2
        assert compare_paths[-1] == "/repos/acme/app/compare/develop...atlas%2Fjuno%2F12-fix"

        # Negative check: third-party commit detected on resolved `develop` compare -> refused
        remote_mode[0] = "third_party_commit"
        with pytest.raises(BranchProvenanceError):
            tools["gh_push_branch"].func(
                repo="acme/app",
                branch="atlas/juno/12-fix",
                bundle_path=str(b2_path),
                bundle_sha256=b2_sha,
            )
        assert len(push_calls) == 2


def test_operation_ledger_store_serializes_concurrent_and_cross_process_puts(tmp_path: Path) -> None:
    ledger_path = tmp_path / "op-ledger.json"
    store1 = OperationLedgerStore(ledger_path)
    store2 = OperationLedgerStore(ledger_path)

    # Subtest A: Two separate OperationLedgerStore instances overlapping in _load -> _save
    first_loaded = threading.Event()
    second_loaded = threading.Event()
    orig_load1 = store1._load
    orig_load2 = store2._load

    def _wrapped_load1() -> dict[str, dict[str, Any]]:
        data = orig_load1()
        first_loaded.set()
        second_loaded.wait(timeout=0.15)
        return data

    def _wrapped_load2() -> dict[str, dict[str, Any]]:
        data = orig_load2()
        second_loaded.set()
        return data

    store1._load = _wrapped_load1  # type: ignore[method-assign]
    store2._load = _wrapped_load2  # type: ignore[method-assign]

    rec_a = OperationIdempotencyRecord(
        operation_id="op_a",
        connector="github",
        action="github_comment",
        repo="acme/app",
        task_id="t1",
        status="committed",
        remote_id="101",
        remote_url="",
        recorded_at=100,
    )
    rec_b = OperationIdempotencyRecord(
        operation_id="op_b",
        connector="github",
        action="github_comment",
        repo="acme/app",
        task_id="t2",
        status="committed",
        remote_id="102",
        remote_url="",
        recorded_at=101,
    )

    t1 = threading.Thread(target=lambda: store1.put(rec_a))
    t2 = threading.Thread(target=lambda: store2.put(rec_b))
    t1.start()
    assert first_loaded.wait(timeout=2.0)
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)

    assert store1.get("op_a") is not None
    assert store1.get("op_b") is not None

    # Subtest B: Cross-process lock enforcement using exclusive_lock on OperationLedgerStore lock path
    src_root = Path(__file__).resolve().parents[1] / "src"
    lock_path = store1._lock_path  # type: ignore[attr-defined]
    child_code = (
        "import sys, time\n"
        f"sys.path.insert(0, {str(src_root)!r})\n"
        "from atlas._filelock import exclusive_lock\n"
        "from atlas.connectors.base import OperationIdempotencyRecord\n"
        "from atlas.connectors.github.client import OperationLedgerStore\n"
        f"store = OperationLedgerStore({str(ledger_path)!r})\n"
        "with exclusive_lock(store._lock_path):\n"
        "    print('LOCKED', flush=True)\n"
        "    time.sleep(0.25)\n"
        "    ops = store._load()\n"
        "    ops['op_child'] = {'operation_id': 'op_child', 'connector': 'github', 'action': 'github_comment', 'repo': 'acme/app', 'task_id': 't3', 'status': 'committed', 'remote_id': '103', 'remote_url': '', 'recorded_at': 102}\n"
        "    store._save(ops)\n"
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
        store1.put(
            OperationIdempotencyRecord(
                operation_id="op_parent",
                connector="github",
                action="github_comment",
                repo="acme/app",
                task_id="t4",
                status="committed",
                remote_id="104",
                remote_url="",
                recorded_at=103,
            )
        )
        elapsed = time.monotonic() - t_start
        out_rc = proc.wait(timeout=5.0)
        assert out_rc == 0
    finally:
        if proc.poll() is None:
            proc.kill()

    assert lock_path.exists()
    assert elapsed >= 0.15
    assert store1.get("op_child") is not None
    assert store1.get("op_parent") is not None
