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
from urllib.parse import urlparse

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from atlas.broker.broker import BrokerError, EmployeeBrokerContext, OwnerKeyBroker
from atlas.broker.leases import InMemoryKekStore, LeaseStore, UrllibRevocationHttpClient
from atlas.broker.task_starts import TaskStartsStore
from atlas.config import Settings
from atlas.employees.cli_ops import _employee_paths, emp_hire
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


class _BrokerServerHarness:
    def __init__(self, *, fail_first_comment_post: bool = False) -> None:
        self.lock = threading.Lock()
        self.ledger: list[tuple[str, str, Any]] = []
        self.prs: dict[int, dict[str, Any]] = {}
        self.issue_comments: dict[int, list[dict[str, Any]]] = {}
        self.review_requests: list[tuple[int, list[str]]] = []
        self.next_pr = 50
        self.next_comment = 500
        self.active_tokens: set[str] = set()
        self.revoked_tokens: set[str] = set()
        self.mint_count = 0
        self.fail_first_comment_post = fail_first_comment_post
        self._comment_post_attempts = 0


@contextlib.contextmanager
def _fake_github_api(*, fail_first_comment_post: bool = False) -> Iterator[tuple[str, _BrokerServerHarness]]:
    harness = _BrokerServerHarness(fail_first_comment_post=fail_first_comment_post)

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
            auth = self.headers.get("Authorization") or ""
            token = auth.split(" ", 1)[1].strip() if " " in auth else ""

            with harness.lock:
                harness.ledger.append((method, parsed.path, body))

                if method == "POST" and parsed.path.endswith("/access_tokens"):
                    harness.mint_count += 1
                    tok = f"ghs_fake_tok_{harness.mint_count}"
                    harness.active_tokens.add(tok)
                    self._send_json(201, {"token": tok, "expires_at": "2099-01-01T00:00:00Z"})
                    return

                if method == "DELETE" and parsed.path == "/installation/token":
                    harness.active_tokens.discard(token)
                    harness.revoked_tokens.add(token)
                    self._send_json(204, None)
                    return

                if method == "GET" and parsed.path == "/installation/repositories":
                    if token in harness.active_tokens:
                        self._send_json(200, {"repositories": [{"full_name": "acme/app"}]})
                    else:
                        self._send_json(401, {"message": "Bad credentials"})
                    return

                if method == "GET" and parsed.path == "/user/1001":
                    self._send_json(200, {"id": 1001, "login": "alice-lead"})
                    return

                if method == "GET" and parsed.path == "/users/alice-lead":
                    self._send_json(200, {"id": 1001, "login": "alice-lead"})
                    return

                # /repos/acme/app/pulls/<n>/requested_reviewers
                if method == "POST" and "/pulls/" in parsed.path and parsed.path.endswith("/requested_reviewers"):
                    pr_num = int(parsed.path.split("/pulls/", 1)[1].split("/", 1)[0])
                    pr = harness.prs.get(pr_num)
                    if pr is None:
                        self._send_json(404, {"message": "Not Found"})
                        return
                    if pr.get("draft") is True:
                        self._send_json(422, {"message": "Review cannot be requested on a draft pull request"})
                        return
                    reviewers = list((body or {}).get("reviewers") or [])
                    harness.review_requests.append((pr_num, reviewers))
                    self._send_json(201, {"requested_reviewers": [{"login": r} for r in reviewers]})
                    return

                # GET /repos/acme/app/pulls/<n>
                if method == "GET" and "/pulls/" in parsed.path:
                    pr_num = int(parsed.path.rsplit("/", 1)[-1])
                    pr = harness.prs.get(pr_num)
                    if pr is None:
                        self._send_json(404, {"message": "Not Found"})
                    else:
                        self._send_json(200, pr)
                    return

                # POST /repos/acme/app/pulls
                if method == "POST" and parsed.path.endswith("/pulls"):
                    num = harness.next_pr
                    harness.next_pr += 1
                    pr_obj = {
                        "number": num,
                        "state": "open",
                        "draft": bool((body or {}).get("draft")),
                        "title": (body or {}).get("title"),
                        "body": (body or {}).get("body"),
                        "head": {"ref": (body or {}).get("head")},
                        "base": {"ref": (body or {}).get("base")},
                        "user": {"id": 777001, "login": "juno-app[bot]"},
                        "html_url": f"https://github.com/acme/app/pull/{num}",
                    }
                    harness.prs[num] = pr_obj
                    self._send_json(201, pr_obj)
                    return

                # GET/POST /repos/acme/app/issues/<n>/comments
                if "/issues/" in parsed.path and parsed.path.endswith("/comments"):
                    issue_num = int(parsed.path.split("/issues/", 1)[1].split("/", 1)[0])
                    if method == "GET":
                        self._send_json(200, harness.issue_comments.get(issue_num, []))
                        return
                    if method == "POST":
                        harness._comment_post_attempts += 1
                        harness.next_comment += 1
                        cid = harness.next_comment
                        comment_obj = {
                            "id": cid,
                            "body": (body or {}).get("body") or "",
                            "user": {"id": 777001, "login": "juno-app[bot]"},
                            "html_url": f"https://github.com/acme/app/issues/{issue_num}#issuecomment-{cid}",
                        }
                        harness.issue_comments.setdefault(issue_num, []).append(comment_obj)
                        if harness.fail_first_comment_post and harness._comment_post_attempts == 1:
                            # Simulate remote server committing the write, then returning 502/timeout to caller
                            self._send_json(502, {"message": "upstream gateway timeout after commit"})
                            return
                        self._send_json(201, comment_obj)
                        return

                if method == "GET" and "/issues/" in parsed.path:
                    issue_num = int(parsed.path.rsplit("/", 1)[-1])
                    self._send_json(200, {"number": issue_num, "title": "Issue title", "body": "Issue body"})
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
        yield f"http://{host}:{port}", harness
    finally:
        server.shutdown()
        server.server_close()


def _setup_broker_and_employee(tmp_path: Path, *, api_base: str) -> dict[str, Any]:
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
    work_dir = paths["work_dir"]
    mirror_dir = owner_ctrl / "git-mirrors" / "juno" / "acme" / "app"
    mirror_dir.mkdir(parents=True, exist_ok=True)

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
        allowed_actions=("github_read", "github_comment", "github_pr", "github_request_review", "github_pr_reply", "git_push"),
        started_at=now - 10,
    )
    return {
        "base_dir": base_dir,
        "owner_ctrl": owner_ctrl,
        "work_dir": work_dir,
        "mirror_dir": mirror_dir,
        "hire_spec": hire_spec,
        "broker": broker,
        "lifecycle_gen": lifecycle_gen,
    }


def test_github_connector_exposes_only_eight_allowed_typed_tools() -> None:
    from atlas.tools.github_connector import GITHUB_CONNECTOR_TOOL_NAMES

    assert GITHUB_CONNECTOR_TOOL_NAMES == frozenset(
        {
            "gh_read_issue",
            "gh_comment_issue",
            "gh_clone_repo",
            "gh_push_branch",
            "gh_open_draft_pr",
            "gh_request_review",
            "gh_read_pr_comments",
            "gh_reply_pr_comment",
        }
    )
    forbidden = {"gh_merge_pr", "gh_close_issue", "gh_close_pr", "gh_approve_pr", "gh_label_issue"}
    assert GITHUB_CONNECTOR_TOOL_NAMES.isdisjoint(forbidden)


def test_gh_clone_repo_strips_credentials_and_blocks_git_hooks(tmp_path: Path) -> None:
    from atlas.connectors.github.client import GitHubConnector, OperationLedgerStore

    with _fake_github_api() as (api_base, _harness):
        fx = _setup_broker_and_employee(tmp_path, api_base=api_base)
        mirror = fx["mirror_dir"]
        subprocess.run(["git", "init", str(mirror)], check=True, capture_output=True, text=True, encoding="utf-8")
        subprocess.run(
            ["git", "-C", str(mirror), "config", "user.email", "owner@example.com"],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        subprocess.run(
            ["git", "-C", str(mirror), "config", "user.name", "Owner"],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        (mirror / "README.md").write_text("hello atlas\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(mirror), "add", "README.md"], check=True, capture_output=True)
        subprocess.run(
            ["git", "-C", str(mirror), "commit", "-m", "initial"],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        # Plant a hook inside the source mirror that must never transfer or execute
        hook = mirror / ".git" / "hooks" / "post-checkout"
        hook.write_text("#!/bin/sh\necho PWNED\n", encoding="utf-8")
        os.chmod(hook, 0o755)

        connector = GitHubConnector(
            hire_spec=fx["hire_spec"],
            broker=fx["broker"],
            op_ledger=OperationLedgerStore(fx["owner_ctrl"] / "op-ledger.json"),
        )
        task_dir = fx["work_dir"] / "tasks" / "task_42"
        cloned = connector.clone_repo_for_task(
            task_dir=task_dir,
            source_mirror_dir=mirror,
            repo="acme/app",
        )
        assert (cloned / "README.md").is_file()
        remotes = subprocess.run(
            ["git", "-C", str(cloned), "remote", "-v"], check=True, capture_output=True, text=True, encoding="utf-8"
        )
        assert remotes.stdout.strip() == ""
        hooks_path = subprocess.run(
            ["git", "-C", str(cloned), "config", "--local", "core.hooksPath"],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        assert hooks_path.stdout.strip() == "/dev/null"
        fsmon = subprocess.run(
            ["git", "-C", str(cloned), "config", "--local", "core.fsmonitor"],
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        assert fsmon.stdout.strip() == "false"
        assert not (cloned / ".git" / "hooks" / "post-checkout").exists()


def test_gh_push_branch_rejects_main_and_third_party_commits_with_zero_server_calls(tmp_path: Path) -> None:
    from atlas.connectors.github.client import (
        BranchProvenanceError,
        GitHubConnector,
        OperationLedgerStore,
    )

    with _fake_github_api() as (api_base, harness):
        fx = _setup_broker_and_employee(tmp_path, api_base=api_base)
        connector = GitHubConnector(
            hire_spec=fx["hire_spec"],
            broker=fx["broker"],
            op_ledger=OperationLedgerStore(fx["owner_ctrl"] / "op-ledger.json"),
        )
        bundle = tmp_path / "dummy.bundle"
        bundle.write_bytes(b"placeholder")

        # 1) Pushing to main is denied locally with ZERO HTTP requests to fake GitHub
        with pytest.raises(ScopeDeniedError) as exc_main:
            connector.push_branch(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                branch="main",
                bundle_path=bundle,
                bundle_sha256="a" * 64,
                expected_issue_number=42,
            )
        assert exc_main.value.code == "protected_branch_denied"
        assert harness.ledger == []

        # 2) Third-party commit on employee branch (T16) triggers BranchProvenanceError with ZERO pushes/mints
        remote_commits = [
            {"sha": "111", "author_id": 777001, "committer_id": 777001},
            {"sha": "222", "author_id": 999999, "committer_id": 999999},
        ]
        with pytest.raises(BranchProvenanceError):
            connector.push_branch(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                branch="atlas/juno/42-fix-config",
                bundle_path=bundle,
                bundle_sha256="a" * 64,
                expected_issue_number=42,
                remote_branch_commits=remote_commits,
                expected_employee_actor_id=777001,
            )
        assert harness.ledger == []


def test_gh_draft_pr_review_request_own_reply_and_idempotent_retry_reconciliation(tmp_path: Path) -> None:
    from atlas.connectors.github.client import GitHubConnector, OperationLedgerStore

    with _fake_github_api() as (api_base, harness):
        fx = _setup_broker_and_employee(tmp_path, api_base=api_base)
        connector = GitHubConnector(
            hire_spec=fx["hire_spec"],
            broker=fx["broker"],
            op_ledger=OperationLedgerStore(fx["owner_ctrl"] / "op-ledger.json"),
        )

        # 1) open_draft_pr always creates draft=True PR on atlas/juno/<issue>-<slug>
        pr_res = connector.open_draft_pr(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            issue_number=42,
            head="atlas/juno/42-fix-config",
            base="main",
            title="Fix config reload bug",
            body="Reproduced with test and fixed.",
        )
        assert pr_res.ok is True
        pr_num = int(pr_res.data["number"])
        assert pr_res.data["draft"] is True

        # 2) reply_pr_comment refuses foreign or non-draft PRs, accepts own open draft PR
        harness.prs[91] = {"number": 91, "state": "open", "draft": True, "user": {"id": 9999}, "head": {"ref": "atlas/juno/91-foreign"}}
        harness.prs[92] = {"number": 92, "state": "open", "draft": False, "user": {"id": 777001}, "head": {"ref": "atlas/juno/92-ready"}}

        for bad_pr in (91, 92):
            posts_before = [x for x in harness.ledger if x[0] == "POST" and "/comments" in x[1]]
            with pytest.raises((ScopeDeniedError, BrokerError)):
                connector.reply_pr_comment(
                    task_id="task_42",
                    session_id="sess_42",
                    lifecycle_gen=fx["lifecycle_gen"],
                    repo="acme/app",
                    pr_number=bad_pr,
                    body="Reply should be denied",
                    employee_actor_id=777001,
                    pr_author_id=int(harness.prs[bad_pr]["user"]["id"]),
                    pr_is_draft=bool(harness.prs[bad_pr]["draft"]),
                )
            posts_after = [x for x in harness.ledger if x[0] == "POST" and "/comments" in x[1]]
            assert posts_after == posts_before

        ok_reply = connector.reply_pr_comment(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            pr_number=pr_num,
            body="Addressed your feedback on branch.",
            employee_actor_id=777001,
            pr_author_id=777001,
            pr_is_draft=True,
        )
        assert ok_reply.ok is True

        # 3) request_review blocks while PR is still draft, blocks unlisted reviewer ID, and succeeds once owner marks PR ready
        with pytest.raises(BrokerError) as draft_rev_err:
            connector.request_review(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                pr_number=pr_num,
                reviewer_ids=(1001,),
                reviewer_logins=("alice-lead",),
            )
        assert draft_rev_err.value.code == "pr_draft_not_ready"

        # Simulate owner marking the draft PR ready for review before requesting reviewers
        harness.prs[pr_num]["draft"] = False
        ledger_before = len(harness.ledger)
        with pytest.raises(ScopeDeniedError) as rev_err:
            connector.request_review(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                pr_number=pr_num,
                reviewer_ids=(9999,),
                reviewer_logins=("outsider",),
            )
        assert rev_err.value.code == "unlisted_reviewer_denied"
        assert len(harness.ledger) == ledger_before

        rev_ok = connector.request_review(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            pr_number=pr_num,
            reviewer_ids=(1001,),
            reviewer_logins=("alice-lead",),
        )
        assert rev_ok.ok is True
        assert (pr_num, ["alice-lead"]) in harness.review_requests

        # 4) comment_issue with deterministic operation_id reconciles committed timeout without double-posting
        harness._comment_post_attempts = 0
        harness.fail_first_comment_post = True
        with pytest.raises(BrokerError):
            connector.comment_issue(
                task_id="task_42",
                session_id="sess_42",
                lifecycle_gen=fx["lifecycle_gen"],
                repo="acme/app",
                issue_number=42,
                body="Plan: add failing test then fix.",
            )
        retried = connector.comment_issue(
            task_id="task_42",
            session_id="sess_42",
            lifecycle_gen=fx["lifecycle_gen"],
            repo="acme/app",
            issue_number=42,
            body="Plan: add failing test then fix.",
        )
        assert retried.ok is True
        assert retried.data["reconciled"] is True
        issue_posts = [x for x in harness.ledger if x[0] == "POST" and x[1] == "/repos/acme/app/issues/42/comments"]
        assert len(issue_posts) == 1
