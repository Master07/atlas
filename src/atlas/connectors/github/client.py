"""Broker-backed GitHub connector actions, offline task clones, provenance checks, and idempotency."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Any, Iterable, Sequence

from ..._filelock import exclusive_lock
from ...employees.contracts import BrokerClient
from ...employees.git_safety import clean_git_env, hardened_git_argv
from ...employees.hire import HireSpec
from ...employees.scope import ScopeDeniedError, enforce_connector_scope
from ...employees.signing import _atomic_write_text, _read_text_nofollow
from ..base import (
    ConnectorActionResult,
    ConnectorError,
    OperationIdempotencyRecord,
    OutboundPayloadBlocked,
    scan_outbound_payload,
)
from .intake import _extract_editor_ids, _extract_rename_history


class BranchProvenanceError(ConnectorError):
    """Raised when an employee branch contains unverified or third-party commits (`T16`)."""

    def __init__(self, detail: str) -> None:
        super().__init__("branch_provenance_denied", detail)


def _unfreeze_json(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(k): _unfreeze_json(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_unfreeze_json(v) for v in value]
    return value


def compute_operation_id(
    task_id: str,
    action: str,
    repo: str,
    target_key: str,
    payload: Any,
) -> str:
    """Compute a collision-resistant deterministic operation ID safe against key-shape maskers."""
    canonical = json.dumps(
        {
            "task_id": task_id,
            "action": action,
            "repo": repo.lower(),
            "target": target_key,
            "payload": payload,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"{digest[:8]}:{digest[8:16]}:{digest[16:24]}"


def _op_marker(operation_id: str) -> str:
    return f"<!-- atlas-op:{operation_id} -->"


_LEDGER_THREAD_LOCK = threading.Lock()
_OP_LOCKS_GUARD = threading.Lock()
_OP_THREAD_LOCKS: dict[str, threading.Lock] = {}


def _thread_lock_for_op(lock_key: str) -> threading.Lock:
    with _OP_LOCKS_GUARD:
        lock = _OP_THREAD_LOCKS.get(lock_key)
        if lock is None:
            lock = threading.Lock()
            _OP_THREAD_LOCKS[lock_key] = lock
        return lock


class OperationLedgerStore:
    """Owner-side `0600` JSON ledger mapping deterministic `operation_id` to write outcomes."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock_path = self.path.parent / f".{self.path.name}.lock"

    @contextmanager
    def operation_lock(self, operation_id: str) -> Iterator[None]:
        """Serialize lookup, reconciliation, submission, and completion recording per operation_id."""
        op_hash = hashlib.sha256(operation_id.encode("utf-8")).hexdigest()[:32]
        lock_file = self.path.parent / ".op-locks" / f"{op_hash}.lock"
        lock_key = os.path.abspath(str(lock_file))
        with _thread_lock_for_op(lock_key), exclusive_lock(lock_file):
            yield

    def _load(self) -> dict[str, dict[str, Any]]:
        if not self.path.exists():
            return {}
        raw = _read_text_nofollow(self.path)
        if not raw.strip():
            return {}
        data = json.loads(raw)
        if not isinstance(data, dict) or not isinstance(data.get("operations"), dict):
            return {}
        return dict(data["operations"])

    def _save(self, operations: dict[str, dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"operations": operations}
        _atomic_write_text(self.path, json.dumps(payload, indent=2, sort_keys=True) + "\n", 0o600)

    def get(self, operation_id: str) -> OperationIdempotencyRecord | None:
        if not self.path.parent.exists():
            return None
        with _LEDGER_THREAD_LOCK, exclusive_lock(self._lock_path):
            entry = self._load().get(operation_id)
        if not isinstance(entry, dict):
            return None
        return OperationIdempotencyRecord(
            operation_id=str(entry.get("operation_id") or operation_id),
            connector=str(entry.get("connector") or "github"),
            action=str(entry.get("action") or ""),
            repo=str(entry.get("repo") or ""),
            task_id=str(entry.get("task_id") or ""),
            status=str(entry.get("status") or ""),
            remote_id=str(entry.get("remote_id") or ""),
            remote_url=str(entry.get("remote_url") or ""),
            recorded_at=int(entry.get("recorded_at") or 0),
        )

    def put(self, record: OperationIdempotencyRecord) -> None:
        with _LEDGER_THREAD_LOCK, exclusive_lock(self._lock_path):
            ops = self._load()
            ops[record.operation_id] = asdict(record)
            self._save(ops)


def _filter_verified_comment_nodes(
    nodes: Sequence[Any],
    *,
    listed_set: frozenset[int],
) -> tuple[bool, list[dict[str, Any]], list[str]]:
    """Verify comment nodes against listed authors/editors; returns `(ok, verified_items, omitted)`."""
    verified_items: list[dict[str, Any]] = []
    omitted_comments: list[str] = []
    for node in nodes:
        if not isinstance(node, Mapping) or type(node.get("databaseId")) is not int:
            return False, [], []
        cid = int(node["databaseId"])
        gql_body = node.get("body")
        if not isinstance(gql_body, str):
            return False, [], []
        author_obj = node.get("author")
        c_author = author_obj.get("databaseId") if isinstance(author_obj, Mapping) else None
        if type(c_author) is not int or c_author <= 0 or c_author not in listed_set:
            omitted_comments.append(f"comment {cid} omitted: unlisted author {c_author}")
            continue
        c_edits_ok, c_editor_ids = _extract_editor_ids(node.get("userContentEdits"))
        if not c_edits_ok:
            omitted_comments.append(f"comment {cid} omitted: unverifiable edit history")
            continue
        if any(eid not in listed_set for eid in c_editor_ids):
            omitted_comments.append(f"comment {cid} omitted: unlisted editor")
            continue
        verified_items.append(
            {
                "id": cid,
                "user": {"id": c_author},
                "body": gql_body,
                "created_at": str(node.get("createdAt") or ""),
                "updated_at": str(node.get("updatedAt") or ""),
            }
        )
    return True, verified_items, omitted_comments


def _re_raise_broker_policy_error(exc: BaseException) -> None:
    if getattr(exc, "code", "") in ("suspended", "scope_denied", "budget_exceeded", "unapproved_task"):
        raise exc


class GitHubConnector:
    """Broker-backed GitHub connector enforcing scope, outbound canary/secret checks, and idempotency."""

    connector_name = "github"

    def __init__(
        self,
        *,
        hire_spec: HireSpec,
        broker: BrokerClient,
        op_ledger: OperationLedgerStore,
        canary_values: Iterable[str] = (),
        canary_paths: Iterable[Path] = (),
        push_only_forks: Iterable[str] = (),
        on_canary_detected: Callable[[str], None] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.hire_spec = hire_spec
        self.broker = broker
        self.op_ledger = op_ledger
        self.canary_values = tuple(canary_values)
        self.canary_paths = tuple(canary_paths)
        self.push_only_forks = tuple(push_only_forks)
        self.on_canary_detected = on_canary_detected
        self.clock = clock or time.time

    def _scan_outbound(self, payload: Any, *, tool_name: str) -> None:
        try:
            scan_outbound_payload(
                payload,
                canary_values=self.canary_values,
                canary_paths=self.canary_paths,
                tool_name=tool_name,
            )
        except OutboundPayloadBlocked as exc:
            if exc.is_canary:
                if self.on_canary_detected is not None:
                    self.on_canary_detected(exc.detail)
                elif hasattr(self.broker, "suspend_employee"):
                    self.broker.suspend_employee(
                        self.hire_spec.employee_id,
                        reason=f"Canary string detected in {tool_name}",
                        trigger="canary",
                    )
            raise

    def clone_repo_for_task(
        self,
        *,
        task_dir: Path,
        source_mirror_dir: Path,
        repo: str,
    ) -> Path:
        """Create an isolated offline clone in `task_dir/repo` with remotes stripped and git hooks disabled."""
        enforce_connector_scope(
            hire_spec=self.hire_spec,
            action="github_clone",
            target_repo=repo,
            push_only_forks=self.push_only_forks,
        )
        mirror_root = Path(source_mirror_dir)
        if mirror_root.is_symlink() or not mirror_root.is_dir():
            raise ScopeDeniedError(
                "invalid_mirror_dir",
                f"Source mirror must be a non-symlink directory: {source_mirror_dir}",
                target=repo,
            )
        task_root = Path(task_dir)
        task_root.mkdir(parents=True, exist_ok=True)
        dest_dir = task_root / "repo"
        if dest_dir.exists() or dest_dir.is_symlink():
            raise ConnectorError("clone_target_exists", f"Destination already exists: {dest_dir}")

        env = clean_git_env()
        subprocess.run(
            [
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.fsmonitor=false",
                "-c",
                "core.sshCommand=/usr/bin/false",
                "-c",
                "credential.helper=",
                "-c",
                "protocol.file.allow=always",
                "clone",
                "--no-hardlinks",
                str(Path(source_mirror_dir)),
                str(dest_dir),
            ],
            env=env,
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        remotes = subprocess.run(
            hardened_git_argv(dest_dir, "remote"),
            env=env,
            check=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        for remote_name in remotes.stdout.splitlines():
            name = remote_name.strip()
            if name:
                subprocess.run(
                    hardened_git_argv(dest_dir, "remote", "remove", name),
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                )
        for cfg_key, cfg_val in (
            ("core.hooksPath", "/dev/null"),
            ("core.fsmonitor", "false"),
            ("core.sshCommand", "/usr/bin/false"),
            ("credential.helper", ""),
        ):
            subprocess.run(
                hardened_git_argv(dest_dir, "config", "--local", cfg_key, cfg_val),
                env=env,
                check=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
        hooks_dir = dest_dir / ".git" / "hooks"
        if hooks_dir.exists():
            shutil.rmtree(hooks_dir)
            hooks_dir.mkdir(parents=True, exist_ok=True)
        return dest_dir

    def verify_branch_provenance(
        self,
        *,
        commits: Sequence[dict[str, Any]],
        expected_employee_author_ids: Iterable[int],
        tracked_tip_sha: str | None = None,
        remote_head_sha: str | None = None,
    ) -> None:
        """Refuse branches carrying third-party or unexpected remote commits (`T16`)."""
        expected_set = {x for x in expected_employee_author_ids if type(x) is int and x > 0}
        if not expected_set:
            raise BranchProvenanceError("No expected employee numeric actor ID provided for provenance check")
        if remote_head_sha and tracked_tip_sha and remote_head_sha != tracked_tip_sha and not commits:
            raise BranchProvenanceError(
                f"Remote branch tip {remote_head_sha} diverged from tracked tip {tracked_tip_sha}"
            )
        for commit in commits:
            if not isinstance(commit, dict):
                raise BranchProvenanceError("Malformed commit record during branch provenance check")
            sha = str(commit.get("sha") or "?")
            author_id = commit.get("author_id")
            committer_id = commit.get("committer_id")
            if type(author_id) is not int or author_id not in expected_set:
                raise BranchProvenanceError(
                    f"Commit {sha} authored by unexpected non-employee numeric ID {author_id!r}"
                )
            if type(committer_id) is not int or committer_id not in expected_set:
                raise BranchProvenanceError(
                    f"Commit {sha} committed by unexpected non-employee numeric ID {committer_id!r}"
                )

    def _list_issue_events_paginated(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        issue_number: int,
        max_pages: int = 50,
    ) -> list[dict[str, Any]]:
        events_out: list[dict[str, Any]] = []
        for page_idx in range(1, max_pages + 1):
            try:
                ev_reply = self.broker.connector_call(
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=lifecycle_gen,
                    connector="github",
                    action="github_read",
                    repo=repo,
                    payload={
                        "issue_number": int(issue_number),
                        "events": True,
                        "page": page_idx,
                        "per_page": 100,
                    },
                )
            except Exception as exc:  # noqa: BLE001
                _re_raise_broker_policy_error(exc)
                raise ConnectorError("unverifiable_issue_history", f"Failed loading issue events: {exc}") from exc

            ev_items = ev_reply.payload.get("items") if isinstance(ev_reply.payload, Mapping) else None
            if not isinstance(ev_items, (list, tuple)):
                raise ConnectorError("unverifiable_issue_history", "Malformed issue events payload from broker")
            events_out.extend(dict(ev) for ev in ev_items if isinstance(ev, Mapping))
            has_next = ev_reply.payload.get("has_next_page") if isinstance(ev_reply.payload, Mapping) else None
            if has_next is True or (has_next is None and len(ev_items) >= 100):
                if not ev_items or page_idx == max_pages:
                    raise ConnectorError("unverifiable_issue_history", "Issue events pagination exceeded safe page bound")
                continue
            break
        return events_out

    def read_issue(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        issue_number: int,
    ) -> ConnectorActionResult:
        enforce_connector_scope(
            hire_spec=self.hire_spec,
            action="github_read",
            target_repo=repo,
            push_only_forks=self.push_only_forks,
        )
        listed_set = frozenset(self.hire_spec.listed_people)
        max_pages = 50

        # 1) Paginate issue events pre-GraphQL and reject any unlisted "renamed" actor.
        pre_events = self._list_issue_events_paginated(
            task_id=task_id,
            session_id=session_id,
            lifecycle_gen=lifecycle_gen,
            repo=repo,
            issue_number=issue_number,
            max_pages=max_pages,
        )
        pre_ok, pre_bad_renamer, pre_renamer_ids, pre_rename_sig = _extract_rename_history(
            pre_events, listed_set=listed_set
        )
        if not pre_ok:
            raise ScopeDeniedError(
                "unlisted_issue_renamer_denied",
                f"Issue {issue_number} renamed by unlisted actor {pre_bad_renamer}",
                target=repo,
            )

        # 2) Read GraphQL issue + comments with atomic body/title/author/editor verification.
        after_cursor: str | None = None
        verified_title = ""
        verified_body = ""
        verified_updated_at = ""
        author_id = 0
        issue_editor_ids: tuple[int, ...] = ()
        verified_comments: list[dict[str, Any]] = []
        omitted_comments: list[str] = []

        for page_idx in range(1, max_pages + 1):
            gql_payload: dict[str, Any] = {
                "issue_number": int(issue_number),
                "issue_edits": True,
            }
            if after_cursor is not None:
                gql_payload["after"] = after_cursor
            try:
                gql_reply = self.broker.connector_call(
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=lifecycle_gen,
                    connector="github",
                    action="github_read",
                    repo=repo,
                    payload=gql_payload,
                )
            except Exception as exc:  # noqa: BLE001
                _re_raise_broker_policy_error(exc)
                raise ConnectorError("unverifiable_issue_history", f"Failed verifying issue edit history: {exc}") from exc

            gql = gql_reply.payload
            if not isinstance(gql, Mapping) or gql.get("errors"):
                raise ConnectorError("unverifiable_issue_history", "Issue GraphQL edit history returned errors")
            data_node = gql.get("data")
            repo_node = data_node.get("repository") if isinstance(data_node, Mapping) else None
            issue_node = repo_node.get("issue") if isinstance(repo_node, Mapping) else None
            if not isinstance(issue_node, Mapping):
                raise ConnectorError("unverifiable_issue_history", "Missing GraphQL issue verification node")

            if page_idx == 1:
                raw_title = issue_node.get("title")
                raw_body = issue_node.get("body")
                if not isinstance(raw_title, str) or not isinstance(raw_body, str):
                    raise ConnectorError("unverifiable_issue_history", "Malformed issue title/body in GraphQL response")
                author_obj = issue_node.get("author")
                raw_author = author_obj.get("databaseId") if isinstance(author_obj, Mapping) else None
                if type(raw_author) is not int or raw_author <= 0 or raw_author not in listed_set:
                    raise ScopeDeniedError(
                        "unlisted_issue_author_denied",
                        f"Issue {issue_number} authored by unlisted actor {raw_author}",
                        target=repo,
                    )
                author_id = int(raw_author)
                edits_ok, issue_editor_ids = _extract_editor_ids(issue_node.get("userContentEdits"))
                if not edits_ok:
                    raise ConnectorError(
                        "unverifiable_issue_history",
                        f"Issue {issue_number} edit history is truncated or unverifiable",
                    )
                enforce_connector_scope(
                    hire_spec=self.hire_spec,
                    action="intake",
                    target_repo=repo,
                    actor_ids=(author_id, *pre_renamer_ids, *issue_editor_ids),
                    push_only_forks=self.push_only_forks,
                )
                verified_title = raw_title
                verified_body = raw_body
                verified_updated_at = str(issue_node.get("updatedAt") or "")

            comments_conn = issue_node.get("comments")
            if not isinstance(comments_conn, Mapping) or not isinstance(comments_conn.get("nodes"), (list, tuple)):
                raise ConnectorError("unverifiable_issue_history", "Malformed GraphQL issue comments connection")
            c_ok, page_verified, page_omitted = _filter_verified_comment_nodes(
                comments_conn["nodes"], listed_set=listed_set
            )
            if not c_ok:
                raise ConnectorError("unverifiable_issue_history", "Malformed GraphQL issue comment node")
            verified_comments.extend(page_verified)
            omitted_comments.extend(page_omitted)

            page_info = comments_conn.get("pageInfo")
            if isinstance(page_info, Mapping) and page_info.get("hasNextPage") is True:
                end_cur = page_info.get("endCursor")
                if page_idx == max_pages or not isinstance(end_cur, str) or not end_cur.strip():
                    raise ConnectorError("unverifiable_issue_history", "Issue comment edit history truncated")
                after_cursor = end_cur.strip()
                continue
            break

        # 3) Revalidate rename history post-GraphQL so concurrent title changes cannot bypass actor checks.
        post_events = self._list_issue_events_paginated(
            task_id=task_id,
            session_id=session_id,
            lifecycle_gen=lifecycle_gen,
            repo=repo,
            issue_number=issue_number,
            max_pages=max_pages,
        )
        post_ok, post_bad_renamer, renamer_ids, post_rename_sig = _extract_rename_history(
            post_events, listed_set=listed_set
        )
        if not post_ok:
            raise ScopeDeniedError(
                "unlisted_issue_renamer_denied",
                f"Issue {issue_number} renamed by unlisted actor {post_bad_renamer}",
                target=repo,
            )
        title_mismatch = bool(
            post_rename_sig and post_rename_sig[-1][2] is not None and post_rename_sig[-1][2] != verified_title
        )
        if post_rename_sig != pre_rename_sig or title_mismatch:
            raise ConnectorError(
                "unverifiable_issue_history",
                f"Issue {issue_number} rename history changed concurrently during verification",
            )
        verified_actors = list(dict.fromkeys((author_id, *renamer_ids, *issue_editor_ids)))
        return ConnectorActionResult(
            ok=True,
            connector="github",
            action="github_read",
            repo=repo,
            operation_id="",
            data={
                "number": int(issue_number),
                "title": verified_title,
                "body": verified_body,
                "updated_at": verified_updated_at,
                "author_id": author_id,
                "verified_actor_ids": verified_actors,
                "comments": verified_comments,
                "omitted_comments": omitted_comments,
                "verification_ok": True,
            },
        )

    def _list_comments_paginated(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        target_key: str,
        number: int,
        per_page: int = 100,
        max_pages: int = 50,
    ) -> list[dict[str, Any]]:
        collected: list[dict[str, Any]] = []
        for page_idx in range(1, max_pages + 1):
            reply = self.broker.connector_call(
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=lifecycle_gen,
                connector="github",
                action="github_read",
                repo=repo,
                payload={
                    target_key: int(number),
                    "comments": True,
                    "page": page_idx,
                    "per_page": per_page,
                },
            )
            items = reply.payload.get("items") if isinstance(reply.payload, Mapping) else None
            if not isinstance(items, (list, tuple)):
                raise ConnectorError("invalid_response", "Malformed comment list payload from broker")
            collected.extend(dict(item) for item in items if isinstance(item, Mapping))
            has_next = reply.payload.get("has_next_page") if isinstance(reply.payload, Mapping) else None
            if has_next is True:
                if not items or page_idx == max_pages:
                    raise ConnectorError("pagination_truncated", "Comment pagination exceeded safe page bound")
                continue
            if has_next is None and len(items) >= per_page:
                if page_idx == max_pages:
                    raise ConnectorError("pagination_truncated", "Comment pagination exceeded safe page bound")
                continue
            break
        return collected

    def read_pr_comments(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        pr_number: int,
    ) -> ConnectorActionResult:
        enforce_connector_scope(
            hire_spec=self.hire_spec,
            action="github_read",
            target_repo=repo,
            push_only_forks=self.push_only_forks,
        )

        def _fail_closed(reason: str) -> ConnectorActionResult:
            return ConnectorActionResult(
                ok=True,
                connector="github",
                action="github_read",
                repo=repo,
                operation_id="",
                data={
                    "items": [],
                    "omitted_comments": [f"pr comments omitted: {reason}"],
                    "verification_ok": False,
                },
            )

        listed_set = frozenset(self.hire_spec.listed_people)
        verified_items: list[dict[str, Any]] = []
        omitted_comments: list[str] = []
        after_cursor: str | None = None
        max_pages = 50
        for page_idx in range(1, max_pages + 1):
            gql_payload: dict[str, Any] = {
                "pr_number": int(pr_number),
                "pr_comment_edits": True,
            }
            if after_cursor is not None:
                gql_payload["after"] = after_cursor
            try:
                gql_reply = self.broker.connector_call(
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=lifecycle_gen,
                    connector="github",
                    action="github_read",
                    repo=repo,
                    payload=gql_payload,
                )
            except Exception as exc:  # noqa: BLE001
                if getattr(exc, "code", "") == "scope_denied":
                    raise
                return _fail_closed("unverifiable edit history")

            gql = gql_reply.payload
            if not isinstance(gql, Mapping) or gql.get("errors"):
                return _fail_closed("unverifiable edit history")
            data_node = gql.get("data")
            repo_node = data_node.get("repository") if isinstance(data_node, Mapping) else None
            pr_node = repo_node.get("pullRequest") if isinstance(repo_node, Mapping) else None
            if not isinstance(pr_node, Mapping):
                return _fail_closed("missing pullRequest verification node")
            pr_head_ref = pr_node.get("headRefName")
            if (
                str(pr_node.get("state") or "").upper() != "OPEN"
                or pr_node.get("isDraft") is not True
                or not isinstance(pr_head_ref, str)
                or not pr_head_ref.startswith(f"atlas/{self.hire_spec.employee}/")
            ):
                return _fail_closed("PR is not an own open draft PR")
            comments_conn = pr_node.get("comments") if isinstance(pr_node, Mapping) else None
            if not isinstance(comments_conn, Mapping):
                return _fail_closed("missing pullRequest comments verification node")
            nodes = comments_conn.get("nodes")
            if not isinstance(nodes, (list, tuple)):
                return _fail_closed("malformed pullRequest comments nodes")
            c_ok, page_verified, page_omitted = _filter_verified_comment_nodes(nodes, listed_set=listed_set)
            if not c_ok:
                return _fail_closed("malformed pullRequest comment verification node")
            verified_items.extend(page_verified)
            omitted_comments.extend(page_omitted)

            page_info = comments_conn.get("pageInfo")
            has_next = isinstance(page_info, Mapping) and page_info.get("hasNextPage") is True
            if has_next:
                end_cur = page_info.get("endCursor") if isinstance(page_info, Mapping) else None
                if page_idx == max_pages or not isinstance(end_cur, str) or not end_cur.strip():
                    return _fail_closed("truncated pullRequest comments edit history")
                after_cursor = end_cur.strip()
                continue
            break

        return ConnectorActionResult(
            ok=True,
            connector="github",
            action="github_read",
            repo=repo,
            operation_id="",
            data={
                "items": verified_items,
                "omitted_comments": omitted_comments,
                "verification_ok": True,
            },
        )

    def _find_comment_by_marker(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        target_key: str,
        number: int,
        marker: str,
        per_page: int = 100,
        max_pages: int = 50,
    ) -> dict[str, Any] | None:
        for page_idx in range(1, max_pages + 1):
            reply = self.broker.connector_call(
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=lifecycle_gen,
                connector="github",
                action="github_read",
                repo=repo,
                payload={
                    target_key: int(number),
                    "comments": True,
                    "page": page_idx,
                    "per_page": per_page,
                },
            )
            items = reply.payload.get("items") if isinstance(reply.payload, Mapping) else None
            if not isinstance(items, (list, tuple)):
                return None
            for item in items:
                if isinstance(item, Mapping) and marker in str(item.get("body") or ""):
                    return dict(item)
            has_next = reply.payload.get("has_next_page") if isinstance(reply.payload, Mapping) else None
            if has_next is True:
                if not items or page_idx == max_pages:
                    raise ConnectorError(
                        "reconciliation_truncated",
                        "Comment pagination exceeded limit during write reconciliation",
                    )
                continue
            if has_next is None and len(items) >= per_page:
                if page_idx == max_pages:
                    raise ConnectorError(
                        "reconciliation_truncated",
                        "Comment pagination exceeded limit during write reconciliation",
                    )
                continue
            break
        return None

    def _find_pr_by_head_and_marker(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        head: str,
        marker: str,
        per_page: int = 100,
        max_pages: int = 50,
    ) -> dict[str, Any] | None:
        for page_idx in range(1, max_pages + 1):
            reply = self.broker.connector_call(
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=lifecycle_gen,
                connector="github",
                action="github_read",
                repo=repo,
                payload={"pulls_head": head, "page": page_idx, "per_page": per_page},
            )
            items = reply.payload.get("items") if isinstance(reply.payload, Mapping) else None
            if not isinstance(items, (list, tuple)):
                return None
            for item in items:
                if isinstance(item, Mapping) and marker in str(item.get("body") or ""):
                    return dict(item)
            has_next = reply.payload.get("has_next_page") if isinstance(reply.payload, Mapping) else None
            if has_next is True:
                if not items or page_idx == max_pages:
                    raise ConnectorError(
                        "reconciliation_truncated",
                        "PR pagination exceeded limit during write reconciliation",
                    )
                continue
            if has_next is None and len(items) >= per_page:
                if page_idx == max_pages:
                    raise ConnectorError(
                        "reconciliation_truncated",
                        "PR pagination exceeded limit during write reconciliation",
                    )
                continue
            break
        return None

    def comment_issue(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        issue_number: int,
        body: str,
        operation_id: str | None = None,
    ) -> ConnectorActionResult:
        enforce_connector_scope(
            hire_spec=self.hire_spec,
            action="github_comment",
            target_repo=repo,
            push_only_forks=self.push_only_forks,
        )
        self._scan_outbound({"body": body, "issue_number": issue_number}, tool_name="gh_comment_issue")

        op_id = operation_id or compute_operation_id(
            task_id, "github_comment", repo, f"issue:{int(issue_number)}", {"body": body}
        )
        marker = _op_marker(op_id)
        with self.op_ledger.operation_lock(op_id):
            existing = self.op_ledger.get(op_id)
            if existing is not None:
                if existing.status == "completed":
                    return ConnectorActionResult(
                        ok=True,
                        connector="github",
                        action="github_comment",
                        repo=repo,
                        operation_id=op_id,
                        data={"id": existing.remote_id, "html_url": existing.remote_url, "reconciled": True},
                    )
                remote_hit = self._find_comment_by_marker(
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    target_key="issue_number",
                    number=int(issue_number),
                    marker=marker,
                )
                if remote_hit is not None:
                    self.op_ledger.put(
                        OperationIdempotencyRecord(
                            operation_id=op_id,
                            connector="github",
                            action="github_comment",
                            repo=repo,
                            task_id=task_id,
                            status="completed",
                            remote_id=str(remote_hit.get("id") or ""),
                            remote_url=str(remote_hit.get("html_url") or ""),
                            recorded_at=int(self.clock()),
                        )
                    )
                    return ConnectorActionResult(
                        ok=True,
                        connector="github",
                        action="github_comment",
                        repo=repo,
                        operation_id=op_id,
                        data={**remote_hit, "reconciled": True},
                    )

            self.op_ledger.put(
                OperationIdempotencyRecord(
                    operation_id=op_id,
                    connector="github",
                    action="github_comment",
                    repo=repo,
                    task_id=task_id,
                    status="pending",
                    recorded_at=int(self.clock()),
                )
            )
            marked_body = f"{body.rstrip()}\n\n{marker}"
            reply = self.broker.connector_call(
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=lifecycle_gen,
                connector="github",
                action="github_comment",
                repo=repo,
                payload={"issue_number": int(issue_number), "body": marked_body},
            )
            self.op_ledger.put(
                OperationIdempotencyRecord(
                    operation_id=op_id,
                    connector="github",
                    action="github_comment",
                    repo=repo,
                    task_id=task_id,
                    status="completed",
                    remote_id=str(reply.payload.get("id") or ""),
                    remote_url=str(reply.url or reply.payload.get("html_url") or ""),
                    recorded_at=int(self.clock()),
                )
            )
            return ConnectorActionResult(
                ok=reply.ok,
                connector="github",
                action="github_comment",
                repo=repo,
                operation_id=op_id,
                data={**dict(reply.payload), "reconciled": False},
            )

    def push_branch(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        branch: str,
        bundle_path: Path,
        bundle_sha256: str,
        base_sha: str | None = None,
        default_branch: str | None = None,
        expected_issue_number: int | None = None,
        remote_branch_commits: Sequence[dict[str, Any]] | None = None,
        expected_employee_actor_id: int | None = None,
        tracked_tip_sha: str | None = None,
        remote_head_sha: str | None = None,
    ) -> ConnectorActionResult:
        enforce_connector_scope(
            hire_spec=self.hire_spec,
            action="git_push",
            target_repo=repo,
            branch=branch,
            default_branch=default_branch,
            expected_issue_number=expected_issue_number,
            push_only_forks=self.push_only_forks,
        )
        self._scan_outbound({"repo": repo, "branch": branch}, tool_name="gh_push_branch")
        if remote_branch_commits is not None or (tracked_tip_sha and remote_head_sha):
            self.verify_branch_provenance(
                commits=remote_branch_commits or (),
                expected_employee_author_ids=(
                    (expected_employee_actor_id,) if expected_employee_actor_id is not None else ()
                ),
                tracked_tip_sha=tracked_tip_sha,
                remote_head_sha=remote_head_sha,
            )

        tip_key = f"branch_tip:{repo.lower()}:{branch}"
        with self.op_ledger.operation_lock(tip_key):
            tip_rec = self.op_ledger.get(tip_key)
            recorded_tip = tracked_tip_sha or (tip_rec.remote_id if tip_rec is not None and tip_rec.remote_id else None)
            prov_payload: dict[str, Any] = {"branch_provenance": branch}
            explicit_base = str(base_sha or default_branch or "").strip()
            if explicit_base:
                prov_payload["base_ref"] = explicit_base
            prov_reply = self.broker.connector_call(
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=lifecycle_gen,
                connector="github",
                action="github_read",
                repo=repo,
                payload=prov_payload,
            )
            prov = prov_reply.payload
            if not isinstance(prov, Mapping):
                raise BranchProvenanceError("Malformed branch provenance response from broker")
            if prov.get("exists") is True:
                if prov.get("truncated") is True:
                    raise BranchProvenanceError(f"Remote branch {branch!r} commit history is truncated or unverifiable")
                remote_head = str(prov.get("head_sha") or "")
                owner_actor_id = prov.get("employee_actor_id")
                if type(owner_actor_id) is not int or owner_actor_id <= 0:
                    raise BranchProvenanceError(
                        "Owner broker github_actor_id is required to verify existing remote branch provenance"
                    )
                if recorded_tip and remote_head != recorded_tip:
                    raise BranchProvenanceError(
                        f"Remote branch tip {remote_head} diverged from owner-recorded tip {recorded_tip}"
                    )
                prov_commits = [
                    _unfreeze_json(c) for c in (prov.get("commits") or ()) if isinstance(c, Mapping)
                ]
                if not remote_head or (not prov_commits and not recorded_tip):
                    raise BranchProvenanceError(f"Existing remote branch {branch!r} has unverifiable provenance")
                self.verify_branch_provenance(
                    commits=prov_commits,
                    expected_employee_author_ids=(owner_actor_id,),
                    tracked_tip_sha=recorded_tip,
                    remote_head_sha=remote_head,
                )

            payload: dict[str, Any] = {
                "branch": branch,
                "bundle_path": str(bundle_path),
                "bundle_sha256": bundle_sha256,
            }
            if base_sha:
                payload["base_sha"] = base_sha
            reply = self.broker.connector_call(
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=lifecycle_gen,
                connector="github",
                action="git_push",
                repo=repo,
                payload=payload,
            )
            tip_sha = str(reply.payload.get("tip_sha") or "")
            if tip_sha:
                self.op_ledger.put(
                    OperationIdempotencyRecord(
                        operation_id=tip_key,
                        connector="github",
                        action="git_push",
                        repo=repo,
                        task_id=task_id,
                        status="completed",
                        remote_id=tip_sha,
                        remote_url=str(reply.url or ""),
                        recorded_at=int(self.clock()),
                    )
                )
            return ConnectorActionResult(
                ok=reply.ok,
                connector="github",
                action="git_push",
                repo=repo,
                operation_id="",
                data={"url": reply.url, **dict(reply.payload)},
            )

    def open_draft_pr(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        head: str,
        base: str = "main",
        title: str,
        body: str,
        issue_number: int | None = None,
        operation_id: str | None = None,
    ) -> ConnectorActionResult:
        enforce_connector_scope(
            hire_spec=self.hire_spec,
            action="github_pr",
            target_repo=repo,
            branch=head,
            expected_issue_number=issue_number,
            push_only_forks=self.push_only_forks,
        )
        self._scan_outbound({"head": head, "base": base, "title": title, "body": body}, tool_name="gh_open_draft_pr")
        op_id = operation_id or compute_operation_id(
            task_id, "github_pr", repo, head, {"base": base, "title": title, "body": body}
        )
        marker = _op_marker(op_id)
        with self.op_ledger.operation_lock(op_id):
            existing = self.op_ledger.get(op_id)
            if existing is not None:
                if existing.status == "completed":
                    pr_num_val: int | str = int(existing.remote_id) if existing.remote_id.isdigit() else existing.remote_id
                    return ConnectorActionResult(
                        ok=True,
                        connector="github",
                        action="github_pr",
                        repo=repo,
                        operation_id=op_id,
                        data={"number": pr_num_val, "html_url": existing.remote_url, "reconciled": True},
                    )
                remote_hit = self._find_pr_by_head_and_marker(
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    head=head,
                    marker=marker,
                )
                if remote_hit is not None:
                    self.op_ledger.put(
                        OperationIdempotencyRecord(
                            operation_id=op_id,
                            connector="github",
                            action="github_pr",
                            repo=repo,
                            task_id=task_id,
                            status="completed",
                            remote_id=str(remote_hit.get("number") or ""),
                            remote_url=str(remote_hit.get("html_url") or ""),
                            recorded_at=int(self.clock()),
                        )
                    )
                    return ConnectorActionResult(
                        ok=True,
                        connector="github",
                        action="github_pr",
                        repo=repo,
                        operation_id=op_id,
                        data={**remote_hit, "reconciled": True},
                    )

            self.op_ledger.put(
                OperationIdempotencyRecord(
                    operation_id=op_id,
                    connector="github",
                    action="github_pr",
                    repo=repo,
                    task_id=task_id,
                    status="pending",
                    recorded_at=int(self.clock()),
                )
            )
            marked_body = f"{body.rstrip()}\n\n{marker}"
            reply = self.broker.connector_call(
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=lifecycle_gen,
                connector="github",
                action="github_pr",
                repo=repo,
                payload={
                    "head": head,
                    "base": base,
                    "title": title,
                    "body": marked_body,
                    "draft": True,
                },
            )
            self.op_ledger.put(
                OperationIdempotencyRecord(
                    operation_id=op_id,
                    connector="github",
                    action="github_pr",
                    repo=repo,
                    task_id=task_id,
                    status="completed",
                    remote_id=str(reply.payload.get("number") or ""),
                    remote_url=str(reply.url or reply.payload.get("html_url") or ""),
                    recorded_at=int(self.clock()),
                )
            )
            return ConnectorActionResult(
                ok=reply.ok,
                connector="github",
                action="github_pr",
                repo=repo,
                operation_id=op_id,
                data={**dict(reply.payload), "reconciled": False},
            )

    def request_review(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        pr_number: int,
        reviewer_ids: Iterable[object],
        reviewer_logins: Sequence[str],
    ) -> ConnectorActionResult:
        rev_ids_tuple = tuple(reviewer_ids)
        enforce_connector_scope(
            hire_spec=self.hire_spec,
            action="github_request_review",
            target_repo=repo,
            reviewer_ids=rev_ids_tuple,
            push_only_forks=self.push_only_forks,
        )
        self._scan_outbound({"pr_number": pr_number, "reviewers": list(reviewer_logins)}, tool_name="gh_request_review")
        reply = self.broker.connector_call(
            task_id=task_id,
            session_id=session_id,
            lifecycle_gen=lifecycle_gen,
            connector="github",
            action="github_request_review",
            repo=repo,
            payload={
                "pr_number": int(pr_number),
                "reviewer_ids": list(rev_ids_tuple),
                "reviewers": list(reviewer_logins),
            },
        )
        return ConnectorActionResult(
            ok=reply.ok,
            connector="github",
            action="github_request_review",
            repo=repo,
            operation_id="",
            data=dict(reply.payload),
        )

    def reply_pr_comment(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        repo: str,
        pr_number: int,
        body: str,
        employee_actor_id: object = None,
        pr_author_id: object = None,
        pr_is_draft: bool | None = None,
        operation_id: str | None = None,
    ) -> ConnectorActionResult:
        if any(val is not None for val in (employee_actor_id, pr_author_id, pr_is_draft)):
            enforce_connector_scope(
                hire_spec=self.hire_spec,
                action="github_pr_reply",
                target_repo=repo,
                pr_author_id=pr_author_id,
                employee_actor_id=employee_actor_id,
                pr_is_draft=bool(pr_is_draft),
                push_only_forks=self.push_only_forks,
            )
        else:
            enforce_connector_scope(
                hire_spec=self.hire_spec,
                action="github_read",
                target_repo=repo,
                push_only_forks=self.push_only_forks,
            )
        self._scan_outbound({"pr_number": pr_number, "body": body}, tool_name="gh_reply_pr_comment")
        op_id = operation_id or compute_operation_id(
            task_id, "github_pr_reply", repo, f"pr:{int(pr_number)}", {"body": body}
        )
        marker = _op_marker(op_id)
        with self.op_ledger.operation_lock(op_id):
            existing = self.op_ledger.get(op_id)
            if existing is not None:
                if existing.status == "completed":
                    cid_val: int | str = int(existing.remote_id) if existing.remote_id.isdigit() else existing.remote_id
                    return ConnectorActionResult(
                        ok=True,
                        connector="github",
                        action="github_pr_reply",
                        repo=repo,
                        operation_id=op_id,
                        data={"id": cid_val, "html_url": existing.remote_url, "reconciled": True},
                    )
                remote_hit = self._find_comment_by_marker(
                    task_id=task_id,
                    session_id=session_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    target_key="pr_number",
                    number=int(pr_number),
                    marker=marker,
                )
                if remote_hit is not None:
                    self.op_ledger.put(
                        OperationIdempotencyRecord(
                            operation_id=op_id,
                            connector="github",
                            action="github_pr_reply",
                            repo=repo,
                            task_id=task_id,
                            status="completed",
                            remote_id=str(remote_hit.get("id") or ""),
                            remote_url=str(remote_hit.get("html_url") or ""),
                            recorded_at=int(self.clock()),
                        )
                    )
                    return ConnectorActionResult(
                        ok=True,
                        connector="github",
                        action="github_pr_reply",
                        repo=repo,
                        operation_id=op_id,
                        data={**remote_hit, "reconciled": True},
                    )

            self.op_ledger.put(
                OperationIdempotencyRecord(
                    operation_id=op_id,
                    connector="github",
                    action="github_pr_reply",
                    repo=repo,
                    task_id=task_id,
                    status="pending",
                    recorded_at=int(self.clock()),
                )
            )
            marked_body = f"{body.rstrip()}\n\n{marker}"
            broker_payload: dict[str, Any] = {
                "pr_number": int(pr_number),
                "body": marked_body,
            }
            if employee_actor_id is not None:
                broker_payload["employee_actor_id"] = int(employee_actor_id)  # type: ignore[arg-type]
            reply = self.broker.connector_call(
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=lifecycle_gen,
                connector="github",
                action="github_pr_reply",
                repo=repo,
                payload=broker_payload,
            )
            self.op_ledger.put(
                OperationIdempotencyRecord(
                    operation_id=op_id,
                    connector="github",
                    action="github_pr_reply",
                    repo=repo,
                    task_id=task_id,
                    status="completed",
                    remote_id=str(reply.payload.get("id") or ""),
                    remote_url=str(reply.url or reply.payload.get("html_url") or ""),
                    recorded_at=int(self.clock()),
                )
            )
            return ConnectorActionResult(
                ok=reply.ok,
                connector="github",
                action="github_pr_reply",
                repo=repo,
                operation_id=op_id,
                data={**dict(reply.payload), "reconciled": False},
            )
