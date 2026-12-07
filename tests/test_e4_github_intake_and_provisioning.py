from __future__ import annotations

import contextlib
import http.server
import json
import os
import threading
import time
from decimal import Decimal
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlparse

import pytest

from atlas.employees.hire import HireSpec, ModelPriceSpec
from atlas.employees.scope import ScopeDeniedError


def _make_hire_spec(
    *,
    targets: tuple[str, ...] = ("acme/app",),
    listed_people: tuple[int, ...] = (1001, 1002),
    now: int | None = None,
) -> HireSpec:
    ts = int(now or time.time())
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


class _FakeGitHubState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.ledger: list[tuple[str, str]] = []
        self.routes: dict[tuple[str, str], tuple[int, Any, dict[str, str]]] = {}
        self.graphql_handler: Any = None
        self.rate_limit_remaining: int = 0
        self.retry_after_seconds: int = 120

    def set_json(
        self,
        method: str,
        path: str,
        body: Any,
        *,
        status: int = 200,
        headers: dict[str, str] | None = None,
    ) -> None:
        with self.lock:
            self.routes[(method.upper(), path)] = (status, body, dict(headers or {}))


@contextlib.contextmanager
def _fake_github_server() -> Iterator[tuple[str, _FakeGitHubState]]:
    state = _FakeGitHubState()

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

        def _handle(self, method: str) -> None:
            parsed = urlparse(self.path)
            content_len = int(self.headers.get("Content-Length") or "0")
            raw_body = self.rfile.read(content_len) if content_len > 0 else b""
            with state.lock:
                state.ledger.append((method, parsed.path))
                if state.rate_limit_remaining > 0:
                    state.rate_limit_remaining -= 1
                    self._send_json(
                        429,
                        {"message": "rate limit exceeded"},
                        {"Retry-After": str(state.retry_after_seconds)},
                    )
                    return
                if method == "POST" and parsed.path == "/graphql" and state.graphql_handler is not None:
                    req_json = json.loads(raw_body.decode("utf-8")) if raw_body else {}
                    status, body, hdrs = state.graphql_handler(req_json)
                    self._send_json(status, body, hdrs)
                    return
                hit = state.routes.get((method, parsed.path))
                if hit is None:
                    self._send_json(404, {"message": "Not Found"}, {})
                    return
                status, body, hdrs = hit
                self._send_json(status, body, hdrs)

        def _send_json(self, status: int, body: Any, headers: dict[str, str]) -> None:
            encoded = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            for k, v in headers.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(encoded)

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


def _install_clean_issue_fixtures(
    state: _FakeGitHubState,
    *,
    repo: str = "acme/app",
    issue_num: int = 12,
    author_id: int = 1001,
    labeller_id: int = 1002,
    issue_editor_ids: tuple[int, ...] = (1001,),
    trigger_event_id: str = "evt-label-100",
    comments: list[dict[str, Any]] | None = None,
    comment_edits: dict[int, list[int]] | None = None,
    has_next_page: bool = False,
) -> None:
    state.set_json(
        "GET",
        f"/repos/{repo}/issues",
        [
            {
                "id": 9000 + issue_num,
                "number": issue_num,
                "title": "Fix bug with config reload",
                "body": "Mentioning alice (@listed) does not bypass numeric ID check",
                "user": {"id": author_id, "login": "user"},
                "updated_at": "2026-12-06T01:02:03Z",
                "labels": [{"name": "atlas-juno"}],
            }
        ],
    )
    state.set_json(
        "GET",
        f"/repos/{repo}/issues/{issue_num}/events",
        [
            {
                "id": trigger_event_id,
                "event": "labeled",
                "label": {"name": "atlas-juno"},
                "actor": {"id": labeller_id, "login": "actor"},
                "created_at": "2026-12-06T01:00:00Z",
            }
        ],
    )
    state.set_json("GET", f"/repos/{repo}/issues/{issue_num}/comments", comments or [])

    c_edits = comment_edits or {}

    def _gql(req_json: dict[str, Any]) -> tuple[int, Any, dict[str, str]]:
        variables = req_json.get("variables") or {}
        if int(variables.get("number") or 0) != issue_num:
            return 404, {"errors": [{"message": "not found"}]}, {}
        comment_nodes = []
        for c in comments or []:
            cid = int(c["id"])
            c_uid = int(c["user"]["id"])
            editors = c_edits.get(cid, [c_uid])
            comment_nodes.append(
                {
                    "databaseId": cid,
                    "body": str(c.get("body") or ""),
                    "createdAt": str(c.get("created_at") or ""),
                    "updatedAt": str(c.get("created_at") or ""),
                    "author": {"databaseId": c_uid},
                    "userContentEdits": {
                        "nodes": [{"editor": {"databaseId": eid}} for eid in editors],
                        "pageInfo": {"hasNextPage": False},
                    },
                }
            )
        return (
            200,
            {
                "data": {
                    "repository": {
                        "issue": {
                            "title": "Fix bug with config reload",
                            "body": "Mentioning alice (@listed) does not bypass numeric ID check",
                            "updatedAt": "2026-12-06T01:02:03Z",
                            "author": {"databaseId": author_id},
                            "userContentEdits": {
                                "nodes": [{"editor": {"databaseId": eid}} for eid in issue_editor_ids],
                                "pageInfo": {"hasNextPage": has_next_page},
                            },
                            "comments": {
                                "nodes": comment_nodes,
                                "pageInfo": {"hasNextPage": False},
                            },
                        }
                    }
                }
            },
            {},
        )

    state.graphql_handler = _gql


def test_github_intake_drops_unlisted_author_and_labeller_without_proposals(tmp_path: Path) -> None:
    from atlas.connectors.github.intake import (
        GitHubVerifiedIntake,
        HttpGitHubIntakeClient,
        IntakeCursorStore,
    )

    hire = _make_hire_spec(targets=("acme/app", "juno-bot/app-fork"), listed_people=(1001, 1002))
    audits: list[dict[str, Any]] = []

    with _fake_github_server() as (api_base, state):
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")

        # 1) Unlisted issue author (9999), even if mentioning listed lead in body -> dropped unconditionally
        cursor_store = IntakeCursorStore(tmp_path / "c1" / "cursor.json")
        intake = GitHubVerifiedIntake(
            hire_spec=hire,
            client=client,
            cursor_store=cursor_store,
            push_only_forks=("juno-bot/app-fork",),
            audit_callback=audits.append,
        )
        _install_clean_issue_fixtures(state, issue_num=10, author_id=9999, labeller_id=1001)
        assert intake.poll_repo("acme/app", now=1000) == []
        assert any(a["event"] == "unlisted_issue_author_denied" for a in audits)

        # 2) Listed author (1001), unlisted labeller (8888) -> dropped unconditionally
        audits.clear()
        _install_clean_issue_fixtures(state, issue_num=11, author_id=1001, labeller_id=8888, issue_editor_ids=(1001,))
        assert intake.poll_repo("acme/app", now=1005) == []
        assert any(a["event"] == "unlisted_issue_labeller_denied" for a in audits)

        # 3) Push-only fork -> refused locally with ZERO HTTP requests
        state.ledger.clear()
        audits.clear()
        with pytest.raises(ScopeDeniedError) as exc_info:
            intake.poll_repo("juno-bot/app-fork", now=1010)
        assert exc_info.value.code == "fork_intake_denied"
        assert state.ledger == []


def test_github_intake_refuses_unlisted_graphql_issue_edit_and_unverifiable_history(tmp_path: Path) -> None:
    from atlas.connectors.github.intake import (
        GitHubVerifiedIntake,
        HttpGitHubIntakeClient,
        IntakeCursorStore,
    )

    hire = _make_hire_spec(listed_people=(1001, 1002))
    audits: list[dict[str, Any]] = []

    with _fake_github_server() as (api_base, state):
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")
        intake = GitHubVerifiedIntake(
            hire_spec=hire,
            client=client,
            cursor_store=IntakeCursorStore(tmp_path / "cursor.json"),
            audit_callback=audits.append,
        )

        # 1) Unlisted editor 7777 in GraphQL userContentEdits -> refused
        _install_clean_issue_fixtures(
            state,
            issue_num=20,
            author_id=1001,
            labeller_id=1002,
            issue_editor_ids=(1001, 7777),
        )
        assert intake.poll_repo("acme/app", now=1000) == []
        assert any(a["event"] == "unlisted_issue_editor_denied" for a in audits)

        # 2) Truncated edit history (hasNextPage=True) -> fail-closed
        audits.clear()
        _install_clean_issue_fixtures(
            state,
            issue_num=21,
            author_id=1001,
            labeller_id=1002,
            issue_editor_ids=(1001,),
            has_next_page=True,
        )
        assert intake.poll_repo("acme/app", now=1010) == []
        assert any(a["event"] == "unverifiable_edit_history" for a in audits)

        # 3) GraphQL endpoint returns HTTP 500 or errors -> fail-closed
        audits.clear()
        state.graphql_handler = lambda _req: (500, {"errors": [{"message": "boom"}]}, {})
        assert intake.poll_repo("acme/app", now=1020) == []
        assert any(a["event"] == "unverifiable_edit_history" for a in audits)


def test_github_intake_strips_unlisted_comment_and_comment_edit(tmp_path: Path) -> None:
    from atlas.connectors.github.intake import (
        GitHubVerifiedIntake,
        HttpGitHubIntakeClient,
        IntakeCursorStore,
    )

    hire = _make_hire_spec(listed_people=(1001, 1002))
    comments = [
        {"id": 101, "user": {"id": 1001}, "body": "Listed lead comment kept", "created_at": "2026-12-06T01:01:00Z"},
        {"id": 102, "user": {"id": 5555}, "body": "UNLISTED_AUTHOR_SECRET_INJECTION", "created_at": "2026-12-06T01:02:00Z"},
        {"id": 103, "user": {"id": 1001}, "body": "EDITED_BY_OUTSIDER_PAYLOAD", "created_at": "2026-12-06T01:03:00Z"},
    ]

    with _fake_github_server() as (api_base, state):
        _install_clean_issue_fixtures(
            state,
            issue_num=30,
            author_id=1001,
            labeller_id=1002,
            issue_editor_ids=(1001,),
            comments=comments,
            comment_edits={101: [1001], 103: [1001, 6666]},
        )
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")
        intake = GitHubVerifiedIntake(
            hire_spec=hire,
            client=client,
            cursor_store=IntakeCursorStore(tmp_path / "cursor.json"),
        )
        events = intake.poll_repo("acme/app", now=1000)
        assert len(events) == 1
        ev = events[0]
        assert [c.comment_id for c in ev.verified_comments] == ["101"]
        assert ev.verified_comments[0].body == "Listed lead comment kept"
        assert len(ev.omitted_comments) == 2
        joined_omitted = "\n".join(ev.omitted_comments)
        assert "102" in joined_omitted and "103" in joined_omitted
        assert "UNLISTED_AUTHOR_SECRET_INJECTION" not in joined_omitted
        assert "EDITED_BY_OUTSIDER_PAYLOAD" not in joined_omitted


def test_github_intake_cursor_dedup_across_restart_and_rate_limit_backoff(tmp_path: Path) -> None:
    from atlas.connectors.github.intake import (
        GitHubVerifiedIntake,
        HttpGitHubIntakeClient,
        IntakeCursorStore,
    )

    hire = _make_hire_spec(listed_people=(1001, 1002))
    cursor_path = tmp_path / "control" / "cursor.json"

    with _fake_github_server() as (api_base, state):
        _install_clean_issue_fixtures(
            state,
            issue_num=12,
            author_id=1001,
            labeller_id=1002,
            issue_editor_ids=(1001,),
            trigger_event_id="evt-100",
        )
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")

        intake1 = GitHubVerifiedIntake(
            hire_spec=hire,
            client=client,
            cursor_store=IntakeCursorStore(cursor_path),
        )
        first = intake1.poll_repo("acme/app", now=1000)
        assert len(first) == 1
        assert (os.stat(cursor_path).st_mode & 0o777) == 0o600

        # Restart simulation before acknowledgment replays pending event; after ack, dedup suppresses it
        intake_unacked = GitHubVerifiedIntake(
            hire_spec=hire,
            client=client,
            cursor_store=IntakeCursorStore(cursor_path),
        )
        replayed = intake_unacked.poll_repo("acme/app", now=1005)
        assert len(replayed) == 1
        intake1.acknowledge_event(first[0])

        intake2 = GitHubVerifiedIntake(
            hire_spec=hire,
            client=client,
            cursor_store=IntakeCursorStore(cursor_path),
        )
        second = intake2.poll_repo("acme/app", now=1010)
        assert second == []

        # Rate limit HTTP 429 triggers backoff window where subsequent polls make 0 HTTP calls
        state.rate_limit_remaining = 1
        state.retry_after_seconds = 120
        assert intake2.poll_repo("acme/app", now=1020) == []

        state.ledger.clear()
        assert intake2.poll_repo("acme/app", now=1080) == []
        assert state.ledger == []  # Still in backoff window -> 0 network calls

        # After backoff expires (1020 + 120 = 1140), poll resumes hitting API
        _install_clean_issue_fixtures(
            state,
            issue_num=13,
            author_id=1001,
            labeller_id=1002,
            issue_editor_ids=(1001,),
            trigger_event_id="evt-101",
        )
        resumed = intake2.poll_repo("acme/app", now=1150)
        assert len(resumed) == 1
        assert resumed[0].item_number == 13
        assert len(state.ledger) > 0


def test_github_provisioning_requires_main_protection_and_narrow_app_permissions() -> None:
    from atlas.connectors.github.intake import HttpGitHubIntakeClient
    from atlas.connectors.github.provisioning import (
        GitHubProvisioningError,
        verify_github_provisioning,
    )

    hire = _make_hire_spec(targets=("acme/app",))

    with _fake_github_server() as (api_base, state):
        client = HttpGitHubIntakeClient(api_base=api_base, token_provider=lambda _r: "tok-1")
        state.set_json(
            "GET",
            "/app",
            {
                "id": 12345,
                "permissions": {"contents": "write", "issues": "write", "pull_requests": "write", "metadata": "read"},
            },
        )
        state.set_json(
            "GET",
            "/installation/repositories",
            {"repositories": [{"full_name": "acme/app"}]},
        )
        state.set_json("GET", "/repos/acme/app", {"full_name": "acme/app", "default_branch": "main"})
        state.set_json(
            "GET",
            "/repos/acme/app/rulesets",
            [
                {
                    "id": 701,
                    "target": "branch",
                    "enforcement": "active",
                    "conditions": {"ref_name": {"include": ["refs/heads/atlas/juno/**"], "exclude": []}},
                    "rules": [{"type": "creation"}, {"type": "update"}, {"type": "non_fast_forward"}],
                    "bypass_actors": [{"actor_type": "Integration", "actor_id": 12345, "bypass_mode": "always"}],
                }
            ],
        )

        # 1) Unprotected main (404 protection & empty rulesets) -> fail closed naming repo
        state.set_json("GET", "/repos/acme/app/rules/branches/main", [])
        with pytest.raises(GitHubProvisioningError, match="acme/app"):
            verify_github_provisioning(hire_spec=hire, client=client)

        # 2) Weak protection (allow_force_pushes enabled) -> fail closed
        state.set_json(
            "GET",
            "/repos/acme/app/branches/main/protection",
            {
                "required_pull_request_reviews": {"required_approving_review_count": 1},
                "allow_force_pushes": {"enabled": True},
            },
        )
        with pytest.raises(GitHubProvisioningError, match="acme/app"):
            verify_github_provisioning(hire_spec=hire, client=client)

        # 3) Strong protection passes repo check, unless App has forbidden permission (workflows: write)
        state.set_json(
            "GET",
            "/repos/acme/app/branches/main/protection",
            {
                "required_pull_request_reviews": {"required_approving_review_count": 1},
                "allow_force_pushes": {"enabled": False},
            },
        )
        state.set_json(
            "GET",
            "/app",
            {"id": 12345, "permissions": {"contents": "write", "workflows": "write"}},
        )
        with pytest.raises(GitHubProvisioningError, match="workflows"):
            verify_github_provisioning(hire_spec=hire, client=client)

        # 4) Extra unlisted repo in installation -> fail closed
        state.set_json(
            "GET",
            "/app",
            {"id": 12345, "permissions": {"contents": "write", "issues": "write", "pull_requests": "write"}},
        )
        state.set_json(
            "GET",
            "/installation/repositories",
            {"repositories": [{"full_name": "acme/app"}, {"full_name": "other/secret"}]},
        )
        with pytest.raises(GitHubProvisioningError, match="other/secret"):
            verify_github_provisioning(hire_spec=hire, client=client)

        # 5) Clean narrow permissions + exact repos + strong protection -> succeeds
        state.set_json(
            "GET",
            "/installation/repositories",
            {"repositories": [{"full_name": "acme/app"}]},
        )
        report = verify_github_provisioning(hire_spec=hire, client=client)
        assert report["ok"] is True
        assert report["verified_repos"] == ["acme/app"]
