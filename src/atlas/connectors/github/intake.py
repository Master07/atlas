"""Owner-side verified GitHub intake (numeric IDs, GraphQL edit history, restart-safe cursor)."""
from __future__ import annotations

import http.client
import json
import re
import ssl
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlencode, urlsplit

from ...employees.hire import HireSpec
from ...employees.scope import ScopeDeniedError, enforce_connector_scope
from ...employees.signing import _atomic_write_text, _read_text_nofollow
from ..base import VerifiedComment, VerifiedExternalEvent

_MAX_PROCESSED_KEYS = 5000
_ISSUE_EDITS_GRAPHQL = """
query IssueAndCommentEdits($owner: String!, $name: String!, $number: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    issue(number: $number) {
      title
      body
      updatedAt
      author { ... on User { databaseId } ... on Bot { databaseId } }
      userContentEdits(first: 100) {
        pageInfo { hasNextPage }
        nodes { editor { ... on User { databaseId } ... on Actor { login } } }
      }
      comments(first: 100, after: $after) {
        pageInfo { hasNextPage endCursor }
        nodes {
          databaseId
          body
          createdAt
          updatedAt
          author { ... on User { databaseId } ... on Bot { databaseId } }
          userContentEdits(first: 100) {
            pageInfo { hasNextPage }
            nodes { editor { ... on User { databaseId } ... on Actor { login } } }
          }
        }
      }
    }
  }
}
""".strip()


class GitHubHttpError(RuntimeError):
    """Sanitized HTTP/API failure from GitHub intake or provisioning endpoints."""

    def __init__(self, status: int, detail: str) -> None:
        self.status = status
        self.detail = detail
        super().__init__(f"GitHub API HTTP {status}: {detail}")


class GitHubRateLimitError(GitHubHttpError):
    """Raised when GitHub responds with rate-limit throttling (HTTP 429 or zero remaining)."""

    def __init__(self, retry_after: int, detail: str = "Rate limit exceeded") -> None:
        self.retry_after = max(1, int(retry_after))
        super().__init__(429, detail)


class IntakeCursorStore:
    """Owner-owned `0600` JSON store for per-repo cursors, deduplication keys, and backoff."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)

    def _load(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"repos": {}}
        raw = _read_text_nofollow(self.path)
        if not raw.strip():
            return {"repos": {}}
        data = json.loads(raw)
        if not isinstance(data, dict) or not isinstance(data.get("repos"), dict):
            return {"repos": {}}
        return data

    def _save(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_text(self.path, json.dumps(data, indent=2, sort_keys=True) + "\n", 0o600)

    def _repo_entry(self, data: dict[str, Any], repo: str) -> dict[str, Any]:
        repos = data.setdefault("repos", {})
        entry = repos.get(repo.lower())
        if not isinstance(entry, dict):
            entry = {"since": None, "backoff_until": 0, "processed_event_keys": [], "pending_events": {}}
            repos[repo.lower()] = entry
        if not isinstance(entry.get("processed_event_keys"), list):
            entry["processed_event_keys"] = []
        if not isinstance(entry.get("pending_events"), dict):
            entry["pending_events"] = {}
        return entry

    def get_since(self, repo: str) -> str | None:
        entry = self._repo_entry(self._load(), repo)
        val = entry.get("since")
        return str(val) if isinstance(val, str) and val.strip() else None

    def get_backoff_until(self, repo: str) -> int:
        entry = self._repo_entry(self._load(), repo)
        raw = entry.get("backoff_until", 0)
        return int(raw) if isinstance(raw, int) and not isinstance(raw, bool) else 0

    def set_backoff_until(self, repo: str, backoff_until: int) -> None:
        data = self._load()
        entry = self._repo_entry(data, repo)
        entry["backoff_until"] = max(0, int(backoff_until))
        self._save(data)

    def is_processed(self, repo: str, dedup_key: str) -> bool:
        entry = self._repo_entry(self._load(), repo)
        return dedup_key in entry["processed_event_keys"]

    def record_pending(
        self,
        repo: str,
        dedup_key: str,
        event_dict: dict[str, Any],
        *,
        since: str | None = None,
    ) -> None:
        data = self._load()
        entry = self._repo_entry(data, repo)
        if dedup_key in entry["processed_event_keys"]:
            return
        entry["pending_events"][dedup_key] = {"event": event_dict, "since": since}
        self._save(data)

    def list_pending(self, repo: str) -> list[tuple[str, dict[str, Any], str | None]]:
        entry = self._repo_entry(self._load(), repo)
        processed = set(entry["processed_event_keys"])
        out: list[tuple[str, dict[str, Any], str | None]] = []
        for dedup_key, item in entry["pending_events"].items():
            if dedup_key in processed or not isinstance(item, dict):
                continue
            ev_data = item.get("event")
            if isinstance(ev_data, dict):
                raw_since = item.get("since")
                out.append((dedup_key, ev_data, str(raw_since) if isinstance(raw_since, str) and raw_since else None))
        return out

    def acknowledge_event(self, repo: str, dedup_key: str, *, since: str | None = None) -> None:
        data = self._load()
        entry = self._repo_entry(data, repo)
        pending_rec = entry["pending_events"].pop(dedup_key, None)
        eff_since = pending_rec.get("since") if isinstance(pending_rec, dict) else since
        keys: list[str] = list(entry["processed_event_keys"])
        if dedup_key not in keys:
            keys.append(dedup_key)
        if len(keys) > _MAX_PROCESSED_KEYS:
            keys = keys[-_MAX_PROCESSED_KEYS:]
        entry["processed_event_keys"] = keys
        if isinstance(eff_since, str) and eff_since:
            prev_since = entry.get("since")
            if not isinstance(prev_since, str) or eff_since > prev_since:
                entry["since"] = eff_since
        entry["backoff_until"] = 0
        self._save(data)

    def mark_processed(self, repo: str, dedup_key: str, *, since: str | None = None) -> None:
        self.acknowledge_event(repo, dedup_key, since=since)

    def advance_since(self, repo: str, since: str | None) -> None:
        """Advance stored incremental poll cursor only monotonically."""
        if not isinstance(since, str) or not since:
            return
        data = self._load()
        entry = self._repo_entry(data, repo)
        prev_since = entry.get("since")
        if not isinstance(prev_since, str) or since > prev_since:
            entry["since"] = since
            entry["backoff_until"] = 0
            self._save(data)

    def clear_pending_since(self, repo: str, dedup_keys: Iterable[str]) -> None:
        """Clear cursor advancement hints on pending events when a later item in the poll batch failed."""
        target_keys = [k for k in dedup_keys if isinstance(k, str) and k]
        if not target_keys:
            return
        data = self._load()
        entry = self._repo_entry(data, repo)
        pending = entry["pending_events"]
        changed = False
        for key in target_keys:
            rec = pending.get(key)
            if isinstance(rec, dict) and rec.get("since") is not None:
                rec["since"] = None
                changed = True
        if changed:
            self._save(data)


def _parse_next_link(link_header: str | None, api_base: str) -> str | None:
    """Parse RFC 8288 `Link` `rel="next"` and refuse cross-origin or out-of-prefix redirects."""
    if not link_header or not isinstance(link_header, str):
        return None
    base_parts = urlsplit(api_base)
    base_scheme = base_parts.scheme.lower()
    base_host = (base_parts.hostname or "").lower()
    base_port = base_parts.port or (443 if base_scheme == "https" else 80)
    base_prefix = base_parts.path.rstrip("/")

    for part in link_header.split(","):
        m = re.match(r"^\s*<([^>]+)>\s*;(.*)$", part.strip())
        if m is None:
            continue
        raw_url, params = m.group(1).strip(), m.group(2)
        if not re.search(r'(?:^|;)\s*rel\s*=\s*"?next"?(?:\s|$|;)', params, re.IGNORECASE):
            continue
        target = urlsplit(raw_url)
        t_scheme = target.scheme.lower()
        t_host = (target.hostname or "").lower()
        t_port = target.port or (443 if t_scheme == "https" else 80)
        if t_scheme != base_scheme or t_host != base_host or t_port != base_port:
            raise GitHubHttpError(400, "Refusing cross-origin pagination Link header")
        sub_path = target.path
        if base_prefix:
            if sub_path == base_prefix:
                sub_path = "/"
            elif sub_path.startswith(f"{base_prefix}/"):
                sub_path = sub_path[len(base_prefix) :]
            else:
                raise GitHubHttpError(400, "Refusing out-of-scope pagination Link path")
        return f"{sub_path}?{target.query}" if target.query else sub_path
    return None


class HttpGitHubIntakeClient:
    """Stdlib REST + GraphQL client for owner-side GitHub intake and provisioning verification."""

    def __init__(
        self,
        *,
        api_base: str = "https://api.github.com",
        token_provider: Callable[[str], str] | None = None,
        app_token_provider: Callable[[], str] | None = None,
        timeout: float = 10.0,
    ) -> None:
        self.api_base = api_base.rstrip("/")
        self.token_provider = token_provider
        self.app_token_provider = app_token_provider
        self.timeout = float(timeout)

    def _request_json_with_headers(
        self,
        method: str,
        path: str,
        *,
        repo_hint: str = "",
        query: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
        auth_kind: str | None = None,
    ) -> tuple[Any, dict[str, str]]:
        parsed = urlsplit(self.api_base)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError(f"Unsupported GitHub API base URL: {self.api_base!r}")

        base_prefix = parsed.path.rstrip("/")
        full_path = f"{base_prefix}{path}"
        if query:
            filtered = {k: v for k, v in query.items() if v is not None}
            if filtered:
                sep = "&" if "?" in full_path else "?"
                full_path = f"{full_path}{sep}{urlencode(filtered)}"

        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "atlas-employee-intake/1.0",
        }
        eff_auth = auth_kind or ("app" if path == "/app" or path.startswith("/app/") else "installation")
        token = ""
        if eff_auth == "app":
            if self.app_token_provider is not None:
                token = self.app_token_provider()
            elif self.token_provider is not None:
                token = self.token_provider("__app__")
        elif self.token_provider is not None:
            token = self.token_provider(repo_hint or "__installation__")
        if token:
            headers["Authorization"] = f"Bearer {token}"

        encoded: bytes | None = None
        if body is not None:
            encoded = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"

        if scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                parsed.hostname,
                parsed.port,
                timeout=self.timeout,
                context=ssl.create_default_context(),
            )
        else:
            conn = http.client.HTTPConnection(parsed.hostname, parsed.port, timeout=self.timeout)
        try:
            conn.request(method.upper(), full_path, body=encoded, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = int(resp.status)
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        finally:
            conn.close()

        if status == 429 or (status == 403 and resp_headers.get("x-ratelimit-remaining") == "0"):
            raw_retry = resp_headers.get("retry-after")
            retry_sec: int | None = None
            if raw_retry:
                try:
                    retry_sec = max(1, int(raw_retry))
                except ValueError:
                    retry_sec = None
            if retry_sec is None:
                raw_reset = resp_headers.get("x-ratelimit-reset")
                if raw_reset:
                    try:
                        retry_sec = max(1, int(raw_reset) - int(time.time()))
                    except ValueError:
                        retry_sec = None
            if retry_sec is None:
                retry_sec = 60
            raise GitHubRateLimitError(retry_sec, f"Rate limited on {method} {path}")

        decoded = raw.decode("utf-8", errors="replace")
        if status < 200 or status >= 300:
            raise GitHubHttpError(status, f"{method} {path} returned HTTP {status}")

        if not decoded.strip():
            return None, resp_headers
        return json.loads(decoded), resp_headers

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        repo_hint: str = "",
        query: dict[str, str] | None = None,
        body: dict[str, Any] | None = None,
        auth_kind: str | None = None,
    ) -> Any:
        data, _hdrs = self._request_json_with_headers(
            method, path, repo_hint=repo_hint, query=query, body=body, auth_kind=auth_kind
        )
        return data

    def _paginate_list(
        self,
        path: str,
        *,
        repo_hint: str = "",
        query: dict[str, str] | None = None,
        per_page: int = 100,
        max_pages: int = 50,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        current_path = path
        first_q = dict(query or {})
        first_q["per_page"] = str(per_page)
        first_q["page"] = "1"
        current_query: dict[str, str] | None = first_q

        for page_idx in range(1, max_pages + 1):
            data, hdrs = self._request_json_with_headers(
                "GET", current_path, repo_hint=repo_hint, query=current_query
            )
            if not isinstance(data, list):
                raise GitHubHttpError(502, f"Expected list response from {path}")
            out.extend(item for item in data if isinstance(item, dict))
            next_link = _parse_next_link(hdrs.get("link"), self.api_base)
            if next_link is not None:
                if page_idx == max_pages:
                    raise GitHubHttpError(502, f"Pagination limit ({max_pages} pages) exceeded on {path}")
                current_path = next_link
                current_query = None
                continue
            if len(data) >= per_page:
                if page_idx == max_pages:
                    raise GitHubHttpError(502, f"Pagination limit ({max_pages} pages) exceeded on {path}")
                next_q = dict(query or {})
                next_q["per_page"] = str(per_page)
                next_q["page"] = str(page_idx + 1)
                current_path = path
                current_query = next_q
                continue
            break
        return out

    def get_json(self, path: str, *, repo_hint: str = "", auth_kind: str | None = None) -> Any:
        return self._request_json("GET", path, repo_hint=repo_hint, auth_kind=auth_kind)

    def list_installation_repositories(
        self,
        *,
        per_page: int = 100,
        max_pages: int = 50,
    ) -> list[dict[str, Any]]:
        repos_out: list[dict[str, Any]] = []
        current_path = "/installation/repositories"
        current_query: dict[str, str] | None = {"per_page": str(per_page), "page": "1"}
        expected_total: int | None = None

        for page_idx in range(1, max_pages + 1):
            data, hdrs = self._request_json_with_headers("GET", current_path, query=current_query)
            raw_repos = data.get("repositories") if isinstance(data, dict) else None
            if not isinstance(raw_repos, list):
                raise GitHubHttpError(502, "Unable to list GitHub App installation repositories")
            if isinstance(data, dict) and type(data.get("total_count")) is int and int(data["total_count"]) >= 0:
                expected_total = int(data["total_count"])
            repos_out.extend(raw_repos)
            next_link = _parse_next_link(hdrs.get("link"), self.api_base)
            if next_link is not None:
                if page_idx == max_pages:
                    raise GitHubHttpError(502, "Installation repositories pagination limit exceeded")
                current_path = next_link
                current_query = None
                continue
            more_by_count = len(raw_repos) >= per_page or (
                expected_total is not None and len(repos_out) < expected_total and len(raw_repos) > 0
            )
            if more_by_count:
                if page_idx == max_pages:
                    raise GitHubHttpError(502, "Installation repositories pagination limit exceeded")
                current_path = "/installation/repositories"
                current_query = {"per_page": str(per_page), "page": str(page_idx + 1)}
                continue
            break

        if expected_total is not None and len(repos_out) < expected_total:
            raise GitHubHttpError(
                502, f"Truncated /installation/repositories list ({len(repos_out)}/{expected_total})"
            )
        return repos_out

    def list_labeled_issues(
        self,
        repo: str,
        *,
        label: str,
        since: str | None = None,
    ) -> list[dict[str, Any]]:
        query = {
            "state": "open",
            "labels": label,
            "sort": "updated",
            "direction": "asc",
        }
        if since:
            query["since"] = since
        return self._paginate_list(f"/repos/{repo}/issues", repo_hint=repo, query=query)

    def list_issue_events(self, repo: str, issue_number: int) -> list[dict[str, Any]]:
        return self._paginate_list(f"/repos/{repo}/issues/{int(issue_number)}/events", repo_hint=repo)

    def list_issue_comments(self, repo: str, issue_number: int) -> list[dict[str, Any]]:
        return self._paginate_list(f"/repos/{repo}/issues/{int(issue_number)}/comments", repo_hint=repo)

    def list_repo_rulesets(self, repo: str, *, includes_parents: bool = True) -> list[dict[str, Any]]:
        return self._paginate_list(
            f"/repos/{repo}/rulesets",
            repo_hint=repo,
            query={"includes_parents": "true" if includes_parents else "false"},
        )

    def fetch_user_content_edits(
        self,
        repo: str,
        issue_number: int,
        *,
        after: str | None = None,
    ) -> dict[str, Any]:
        owner, name = repo.split("/", 1)
        return self._request_json(
            "POST",
            "/graphql",
            repo_hint=repo,
            body={
                "query": _ISSUE_EDITS_GRAPHQL,
                "variables": {
                    "owner": owner,
                    "name": name,
                    "number": int(issue_number),
                    "after": after,
                },
            },
        )


def _extract_editor_ids(edit_conn: Any) -> tuple[bool, tuple[int, ...]]:
    """Return `(verifiable, editor_database_ids)` failing closed on truncated/missing actors."""
    if not isinstance(edit_conn, Mapping):
        return False, ()
    page_info = edit_conn.get("pageInfo")
    if isinstance(page_info, Mapping) and page_info.get("hasNextPage") is True:
        return False, ()
    nodes = edit_conn.get("nodes")
    if not isinstance(nodes, (list, tuple)):
        return False, ()
    ids: list[int] = []
    for node in nodes:
        if not isinstance(node, Mapping):
            return False, ()
        editor = node.get("editor")
        if not isinstance(editor, Mapping):
            return False, ()
        db_id = editor.get("databaseId")
        if type(db_id) is not int or db_id <= 0:
            return False, ()
        if db_id not in ids:
            ids.append(db_id)
    return True, tuple(ids)


def _extract_rename_history(
    events: Iterable[Any],
    *,
    listed_set: frozenset[int],
) -> tuple[bool, Any, tuple[int, ...], tuple[tuple[Any, int, str | None], ...]]:
    """Verify all `"renamed"` issue events were performed by listed actors and capture snapshot signature."""
    renamer_ids: list[int] = []
    sig: list[tuple[Any, int, str | None]] = []
    for ev in events:
        if isinstance(ev, Mapping) and ev.get("event") == "renamed":
            actor_obj = ev.get("actor")
            r_id = actor_obj.get("id") if isinstance(actor_obj, Mapping) else None
            if type(r_id) is not int or r_id <= 0 or r_id not in listed_set:
                return False, r_id, (), ()
            if r_id not in renamer_ids:
                renamer_ids.append(r_id)
            rename_obj = ev.get("rename")
            rename_to = (
                str(rename_obj.get("to"))
                if isinstance(rename_obj, Mapping) and isinstance(rename_obj.get("to"), str)
                else None
            )
            sig.append((ev.get("id"), r_id, rename_to))
    return True, None, tuple(renamer_ids), tuple(sig)


def _event_to_dict(ev: VerifiedExternalEvent) -> dict[str, Any]:
    return {
        "connector": ev.connector,
        "repo": ev.repo,
        "item_kind": ev.item_kind,
        "item_number": int(ev.item_number),
        "trigger_event_id": ev.trigger_event_id,
        "title": ev.title,
        "body": ev.body,
        "outside_source": ev.outside_source,
        "verified_actor_ids": list(ev.verified_actor_ids),
        "verified_comments": [
            {
                "comment_id": c.comment_id,
                "author_id": int(c.author_id),
                "body": c.body,
                "created_at": c.created_at,
                "editor_ids": list(c.editor_ids),
            }
            for c in ev.verified_comments
        ],
        "omitted_comments": list(ev.omitted_comments),
        "updated_at": ev.updated_at,
    }


def _event_from_dict(raw: dict[str, Any]) -> VerifiedExternalEvent:
    comments = tuple(
        VerifiedComment(
            comment_id=str(c["comment_id"]),
            author_id=int(c["author_id"]),
            body=str(c.get("body") or ""),
            created_at=str(c.get("created_at") or ""),
            editor_ids=tuple(int(e) for e in (c.get("editor_ids") or [])),
        )
        for c in (raw.get("verified_comments") or [])
        if isinstance(c, dict)
    )
    return VerifiedExternalEvent(
        connector=str(raw["connector"]),
        repo=str(raw["repo"]),
        item_kind=str(raw["item_kind"]),
        item_number=int(raw["item_number"]),
        trigger_event_id=str(raw["trigger_event_id"]),
        title=str(raw.get("title") or ""),
        body=str(raw.get("body") or ""),
        outside_source=str(raw.get("outside_source") or "github_issue"),
        verified_actor_ids=tuple(int(a) for a in (raw.get("verified_actor_ids") or [])),
        verified_comments=comments,
        omitted_comments=tuple(str(x) for x in (raw.get("omitted_comments") or [])),
        updated_at=str(raw.get("updated_at") or ""),
    )


class GitHubVerifiedIntake:
    """Owner-side verified intake checking numeric IDs, labels, and GraphQL edit history."""

    def __init__(
        self,
        *,
        hire_spec: HireSpec,
        client: HttpGitHubIntakeClient,
        cursor_store: IntakeCursorStore,
        trigger_label: str = "atlas-juno",
        push_only_forks: Iterable[str] = (),
        audit_callback: Callable[[dict[str, Any]], None] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.hire_spec = hire_spec
        self.client = client
        self.cursor_store = cursor_store
        self.trigger_label = trigger_label
        self.push_only_forks = tuple(push_only_forks)
        self.audit_callback = audit_callback
        self.clock = clock or time.time

    def _audit(self, event: str, **fields: Any) -> None:
        if self.audit_callback is not None:
            self.audit_callback({"event": event, "employee": self.hire_spec.employee, **fields})

    def dedup_key_for_event(self, event: VerifiedExternalEvent) -> str:
        return f"{event.repo.lower()}#{int(event.item_number)}:{event.trigger_event_id}"

    def acknowledge_event(self, event: VerifiedExternalEvent) -> None:
        """Persist completion of durable task creation so this intake event is not replayed."""
        self.cursor_store.acknowledge_event(
            event.repo,
            self.dedup_key_for_event(event),
            since=event.updated_at or None,
        )

    def poll_repo(
        self,
        repo: str,
        *,
        now: int | None = None,
        on_event: Callable[[VerifiedExternalEvent], Any] | None = None,
    ) -> list[VerifiedExternalEvent]:
        """Poll `repo` incrementally, persisting pending events until acknowledged or handed to `on_event`."""
        now_ts = int(now if now is not None else self.clock())
        try:
            enforce_connector_scope(
                hire_spec=self.hire_spec,
                action="intake",
                target_repo=repo,
                push_only_forks=self.push_only_forks,
            )
        except ScopeDeniedError as exc:
            self._audit(exc.code, repo=repo, detail=exc.detail)
            raise

        backoff_until = self.cursor_store.get_backoff_until(repo)
        if now_ts < backoff_until:
            self._audit("rate_limit_backoff_active", repo=repo, backoff_until=backoff_until)
            return []

        since = self.cursor_store.get_since(repo)
        listed_set = frozenset(self.hire_spec.listed_people)
        events_out: list[VerifiedExternalEvent] = []
        seen_keys: set[str] = set()

        for pending_key, raw_pending, pending_since in self.cursor_store.list_pending(repo):
            if pending_key in seen_keys:
                continue
            try:
                replayed = _event_from_dict(raw_pending)
            except (KeyError, TypeError, ValueError):
                continue
            seen_keys.add(pending_key)
            if on_event is not None:
                on_event(replayed)
                self.cursor_store.acknowledge_event(repo, pending_key, since=pending_since)
            events_out.append(replayed)

        cursor_blocked = False
        acked_rest_timestamps: list[str] = []
        pending_in_pass: list[str] = []
        try:
            issues = self.client.list_labeled_issues(repo, label=self.trigger_label, since=since)
            for issue in issues:
                if "pull_request" in issue:
                    continue
                issue_num = issue.get("number")
                if type(issue_num) is not int or issue_num <= 0:
                    continue

                author_id = (issue.get("user") or {}).get("id")
                if type(author_id) is not int or author_id <= 0 or author_id not in listed_set:
                    self._audit("unlisted_issue_author_denied", repo=repo, issue_number=issue_num, actor_id=author_id)
                    continue

                raw_labels = issue.get("labels")
                has_active_label = isinstance(raw_labels, list) and any(
                    isinstance(lbl, dict) and lbl.get("name") == self.trigger_label for lbl in raw_labels
                )
                if not has_active_label:
                    self._audit("trigger_label_not_active", repo=repo, issue_number=issue_num, actor_id=None)
                    continue

                try:
                    issue_events = self.client.list_issue_events(repo, issue_num)
                except GitHubHttpError as exc:
                    if isinstance(exc, GitHubRateLimitError):
                        raise
                    cursor_blocked = True
                    self._audit("unverifiable_event_history", repo=repo, issue_number=issue_num, status=exc.status)
                    continue
                label_events = [
                    ev
                    for ev in issue_events
                    if isinstance(ev, dict)
                    and ev.get("event") in ("labeled", "unlabeled")
                    and isinstance(ev.get("label"), dict)
                    and ev["label"].get("name") == self.trigger_label
                ]
                if not label_events or label_events[-1].get("event") != "labeled":
                    self._audit("unlisted_issue_labeller_denied", repo=repo, issue_number=issue_num, actor_id=None)
                    continue
                latest_label_ev = label_events[-1]
                trigger_event_id = str(latest_label_ev.get("id") or "").strip()
                labeller_id = (latest_label_ev.get("actor") or {}).get("id")
                if (
                    not trigger_event_id
                    or type(labeller_id) is not int
                    or labeller_id <= 0
                    or labeller_id not in listed_set
                ):
                    self._audit(
                        "unlisted_issue_labeller_denied",
                        repo=repo,
                        issue_number=issue_num,
                        actor_id=labeller_id,
                    )
                    continue

                rename_ok, unlisted_renamer, renamer_actor_ids, pre_rename_sig = _extract_rename_history(
                    issue_events, listed_set=listed_set
                )
                if not rename_ok:
                    self._audit(
                        "unlisted_issue_renamer_denied",
                        repo=repo,
                        issue_number=issue_num,
                        actor_id=unlisted_renamer,
                    )
                    continue

                dedup_key = f"{repo.lower()}#{issue_num}:{trigger_event_id}"
                if dedup_key in seen_keys or self.cursor_store.is_processed(repo, dedup_key):
                    continue

                after_cursor: str | None = None
                issue_node: dict[str, Any] | None = None
                issue_editor_ids: tuple[int, ...] = ()
                all_comment_nodes: list[dict[str, Any]] = []
                gql_failed_retryable = False
                gql_aborted = False
                max_comment_pages = 50

                for page_idx in range(1, max_comment_pages + 1):
                    try:
                        gql = self.client.fetch_user_content_edits(repo, issue_num, after=after_cursor)
                    except GitHubHttpError as exc:
                        if isinstance(exc, GitHubRateLimitError):
                            raise
                        self._audit("unverifiable_edit_history", repo=repo, issue_number=issue_num, status=exc.status)
                        gql_failed_retryable = True
                        gql_aborted = True
                        break

                    if not isinstance(gql, dict) or gql.get("errors"):
                        self._audit("unverifiable_edit_history", repo=repo, issue_number=issue_num, reason="graphql_errors")
                        gql_failed_retryable = True
                        gql_aborted = True
                        break

                    cur_issue = ((gql.get("data") or {}).get("repository") or {}).get("issue")
                    if not isinstance(cur_issue, dict):
                        self._audit("unverifiable_edit_history", repo=repo, issue_number=issue_num, reason="missing_issue_node")
                        gql_failed_retryable = True
                        gql_aborted = True
                        break

                    if page_idx == 1:
                        issue_node = cur_issue
                        if not isinstance(cur_issue.get("title"), str) or not isinstance(cur_issue.get("body"), str):
                            self._audit(
                                "unverifiable_edit_history",
                                repo=repo,
                                issue_number=issue_num,
                                reason="missing_issue_body",
                            )
                            gql_failed_retryable = True
                            gql_aborted = True
                            break
                        gql_author = cur_issue.get("author")
                        if isinstance(gql_author, dict):
                            gql_author_id = gql_author.get("databaseId")
                            if (
                                gql_author_id is not None
                                and (type(gql_author_id) is not int or gql_author_id != author_id or gql_author_id not in listed_set)
                            ):
                                self._audit(
                                    "unlisted_issue_author_denied",
                                    repo=repo,
                                    issue_number=issue_num,
                                    actor_id=gql_author_id,
                                )
                                gql_aborted = True
                                break

                        edits_ok, issue_editor_ids = _extract_editor_ids(cur_issue.get("userContentEdits"))
                        if not edits_ok:
                            self._audit(
                                "unverifiable_edit_history",
                                repo=repo,
                                issue_number=issue_num,
                                reason="truncated_or_unverifiable_issue_edits",
                            )
                            gql_aborted = True
                            break

                        try:
                            enforce_connector_scope(
                                hire_spec=self.hire_spec,
                                action="intake",
                                target_repo=repo,
                                actor_ids=(author_id, labeller_id, *renamer_actor_ids, *issue_editor_ids),
                                push_only_forks=self.push_only_forks,
                            )
                        except ScopeDeniedError:
                            self._audit(
                                "unlisted_issue_editor_denied",
                                repo=repo,
                                issue_number=issue_num,
                                editor_ids=list(issue_editor_ids),
                            )
                            gql_aborted = True
                            break

                    comments_conn = cur_issue.get("comments")
                    if not isinstance(comments_conn, dict):
                        self._audit(
                            "unverifiable_edit_history",
                            repo=repo,
                            issue_number=issue_num,
                            reason="missing_comments_node",
                        )
                        gql_failed_retryable = True
                        gql_aborted = True
                        break
                    nodes = comments_conn.get("nodes")
                    if not isinstance(nodes, list):
                        self._audit(
                            "unverifiable_edit_history",
                            repo=repo,
                            issue_number=issue_num,
                            reason="malformed_comments_nodes",
                        )
                        gql_failed_retryable = True
                        gql_aborted = True
                        break
                    all_comment_nodes.extend(n for n in nodes if isinstance(n, dict))

                    c_page_info = comments_conn.get("pageInfo")
                    if isinstance(c_page_info, dict) and c_page_info.get("hasNextPage") is True:
                        end_cur = c_page_info.get("endCursor")
                        if page_idx == max_comment_pages or not isinstance(end_cur, str) or not end_cur.strip():
                            self._audit(
                                "unverifiable_edit_history",
                                repo=repo,
                                issue_number=issue_num,
                                reason="truncated_comments_pagination",
                            )
                            gql_failed_retryable = True
                            gql_aborted = True
                            break
                        after_cursor = end_cur.strip()
                        continue
                    break

                if gql_aborted or issue_node is None:
                    if gql_failed_retryable:
                        cursor_blocked = True
                    continue

                # Revalidate rename events after GraphQL so a concurrent title rename cannot sneak past `userContentEdits`.
                try:
                    post_events = self.client.list_issue_events(repo, issue_num)
                except GitHubHttpError as exc:
                    if isinstance(exc, GitHubRateLimitError):
                        raise
                    cursor_blocked = True
                    self._audit("unverifiable_event_history", repo=repo, issue_number=issue_num, status=exc.status)
                    continue
                post_rename_ok, post_bad_renamer, post_renamer_ids, post_rename_sig = _extract_rename_history(
                    post_events, listed_set=listed_set
                )
                if not post_rename_ok:
                    self._audit(
                        "unlisted_issue_renamer_denied",
                        repo=repo,
                        issue_number=issue_num,
                        actor_id=post_bad_renamer,
                    )
                    continue
                gql_title = str(issue_node.get("title") or "")
                title_mismatch = bool(
                    post_rename_sig and post_rename_sig[-1][2] is not None and post_rename_sig[-1][2] != gql_title
                )
                if post_rename_sig != pre_rename_sig or title_mismatch:
                    cursor_blocked = True
                    self._audit(
                        "unverifiable_edit_history",
                        repo=repo,
                        issue_number=issue_num,
                        reason="concurrent_issue_rename",
                    )
                    continue
                renamer_actor_ids = post_renamer_ids

                verified_comments: list[VerifiedComment] = []
                omitted_comments: list[str] = []
                for node in all_comment_nodes:
                    cid = node.get("databaseId")
                    c_author = (node.get("author") or {}).get("databaseId") if isinstance(node.get("author"), dict) else None
                    c_body = node.get("body")
                    if type(c_author) is not int or c_author <= 0 or c_author not in listed_set:
                        omitted_comments.append(f"comment {cid} omitted: unlisted author {c_author}")
                        self._audit("omitted_unlisted_comment_author", repo=repo, issue_number=issue_num, comment_id=cid)
                        continue
                    if type(cid) is not int or not isinstance(c_body, str):
                        omitted_comments.append(f"comment {cid} omitted: unverifiable edit history")
                        self._audit("omitted_unverifiable_comment", repo=repo, issue_number=issue_num, comment_id=cid)
                        continue
                    c_edits_ok, c_editor_ids = _extract_editor_ids(node.get("userContentEdits"))
                    if not c_edits_ok:
                        omitted_comments.append(f"comment {cid} omitted: unverifiable edit history")
                        self._audit("omitted_unverifiable_comment", repo=repo, issue_number=issue_num, comment_id=cid)
                        continue
                    if any(eid not in listed_set for eid in c_editor_ids):
                        omitted_comments.append(f"comment {cid} omitted: unlisted editor")
                        self._audit("omitted_unlisted_comment_editor", repo=repo, issue_number=issue_num, comment_id=cid)
                        continue
                    verified_comments.append(
                        VerifiedComment(
                            comment_id=str(cid),
                            author_id=c_author,
                            body=c_body,
                            created_at=str(node.get("createdAt") or ""),
                            editor_ids=c_editor_ids,
                        )
                    )

                verified_actors = tuple(dict.fromkeys((author_id, labeller_id, *renamer_actor_ids, *issue_editor_ids)))
                rest_updated_at = str(issue.get("updated_at") or "")
                updated_at = str(issue_node.get("updatedAt") or rest_updated_at or "")
                ev_obj = VerifiedExternalEvent(
                    connector="github",
                    repo=repo,
                    item_kind="issue",
                    item_number=issue_num,
                    trigger_event_id=trigger_event_id,
                    title=str(issue_node.get("title") or ""),
                    body=str(issue_node.get("body") or ""),
                    outside_source="github_issue",
                    verified_actor_ids=verified_actors,
                    verified_comments=tuple(verified_comments),
                    omitted_comments=tuple(omitted_comments),
                    updated_at=updated_at,
                )
                cursor_since = None if cursor_blocked else (rest_updated_at or None)
                seen_keys.add(dedup_key)
                if on_event is not None:
                    self.cursor_store.record_pending(repo, dedup_key, _event_to_dict(ev_obj), since=None)
                    on_event(ev_obj)
                    self.cursor_store.acknowledge_event(repo, dedup_key, since=None)
                    if cursor_since:
                        acked_rest_timestamps.append(cursor_since)
                else:
                    self.cursor_store.record_pending(repo, dedup_key, _event_to_dict(ev_obj), since=cursor_since)
                    pending_in_pass.append(dedup_key)
                self._audit(
                    "verified_intake_accepted",
                    repo=repo,
                    issue_number=issue_num,
                    trigger_event_id=trigger_event_id,
                    verified_actor_ids=list(verified_actors),
                    omitted_comments_count=len(omitted_comments),
                )
                events_out.append(ev_obj)
        except GitHubRateLimitError as exc:
            if pending_in_pass:
                self.cursor_store.clear_pending_since(repo, pending_in_pass)
            self.cursor_store.set_backoff_until(repo, now_ts + exc.retry_after)
            self._audit("rate_limit_backoff", repo=repo, retry_after=exc.retry_after)
            return events_out

        if cursor_blocked:
            if pending_in_pass:
                self.cursor_store.clear_pending_since(repo, pending_in_pass)
        elif acked_rest_timestamps:
            self.cursor_store.advance_since(repo, max(acked_rest_timestamps))

        return events_out
