"""Owner key broker: task-bound model proxy, GitHub App connector/push, and BrokerHook (A2 §§6, 7.3, 13)."""
from __future__ import annotations

from atlas.providers.base import SystemPromptChanged
import base64
import http.client
import json
import os
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from .. import usage
from ..config import Settings
from ..employees.canaries import detect_canary_in_action, redact_canary_text
from ..employees.checks import check_employee_action
from ..employees.contracts import (
    BrokerClient,
    BrokerConnectorReply,
    BrokerHook,
    BrokerModelReply,
    OffboardHookResult,
)
from ..employees.git_safety import (
    BundleRejectionError,
    clean_git_env,
    cleanup_temp_ref,
    hardened_git_argv,
    inspect_and_unbundle,
    stage_and_verify_bundle,
)
from ..employees.registry import EmployeeSuspensionStore, SignedSuspensionRecord
from ..employees.signing import DecisionVerifier, EffectiveDecisionState
from ..employees.tripwire import (
    EVENTS_FILENAME,
    LATCH_FILENAME,
    owner_invalidate_suspensions_on_enospc,
    read_owner_arm_nonce,
    read_tripwire_events,
    trigger_local_tripwire,
    verify_tripwire_token,
)
from ..lifecycle.triggers import estimate_employee_call_cost_usd
from ..providers.base import LLMResponse, ToolSpec
from ..providers.errors import mask_everything, redact_messages, redact_secrets
from .leases import (
    LeaseRecoveryError,
    LeaseStore,
    RevocationHttpClient,
    UrllibRevocationHttpClient,
)
from .task_starts import TaskStartRecord, TaskStartsStore, UnapprovedTaskError

_ALLOWED_GITHUB_ACTIONS = frozenset(
    {"github_read", "github_comment", "github_pr", "github_request_review", "github_pr_reply", "git_push"}
)
_SAFE_TASK_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_SAFE_BRANCH_NAME_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")
_SAFE_REPO_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$")


def _validate_repo_slug(repo: str) -> tuple[str, str]:
    """Validate GitHub `owner/repo` slug with no dot/hidden traversal segments."""
    if not _SAFE_REPO_RE.fullmatch(repo):
        raise BrokerError("scope_denied", f"Invalid repository slug: {repo!r}")
    owner, repo_name = repo.split("/", 1)
    if owner in (".", "..", ".staging") or repo_name in (".", "..", ".staging"):
        raise BrokerError("scope_denied", f"Forbidden repository path component in {repo!r}")
    return owner, repo_name


def _resolve_repo_mirror_dir(emp_mirror_root: Path, repo: str) -> Path:
    """Resolve `git-mirrors/<employee>/<owner>/<repo>` strictly without symlinks or traversal."""
    owner, repo_name = _validate_repo_slug(repo)
    owner_dir = emp_mirror_root / owner
    mirror_dir = owner_dir / repo_name
    for p in (emp_mirror_root, owner_dir, mirror_dir):
        if p.is_symlink():
            raise BrokerError("scope_denied", f"Owner git mirror path cannot be a symlink: {p}")
    real_root = Path(os.path.realpath(emp_mirror_root))
    real_mirror = Path(os.path.realpath(mirror_dir))
    if real_mirror == real_root or real_root not in real_mirror.parents:
        raise BrokerError("scope_denied", f"Repository mirror {mirror_dir} escapes {emp_mirror_root}")
    return mirror_dir


def _verify_mirror_origin(mirror_dir: Path, repo: str) -> None:
    """Verify owner mirror `remote.origin.url` matches `https://github.com/<repo>(.git)`."""
    if not (mirror_dir / ".git").exists() and not (mirror_dir / "HEAD").exists():
        raise BrokerError("scope_denied", f"Owner mirror missing for repository {repo}: {mirror_dir}")
    proc = subprocess.run(
        hardened_git_argv(mirror_dir, "config", "--local", "--get", "remote.origin.url"),
        env=clean_git_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=10,
    )
    if proc.returncode != 0:
        raise BrokerError("scope_denied", f"Owner mirror {mirror_dir} is missing remote.origin.url for {repo}")
    raw_url = proc.stdout.strip().rstrip("/")
    norm_url = raw_url[:-4] if raw_url.endswith(".git") else raw_url
    expected_url = f"https://github.com/{repo}"
    if norm_url != expected_url:
        raise BrokerError(
            "scope_denied",
            f"Owner mirror {mirror_dir} origin {raw_url!r} does not match {expected_url}.git",
        )
    for cfg_pattern, cfg_label in ((r"^url\.", "url.*"), (r"^http\.", "http.*")):
        cfg_proc = subprocess.run(
            hardened_git_argv(mirror_dir, "config", "--local", "--get-regexp", cfg_pattern),
            env=clean_git_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
        )
        if cfg_proc.returncode not in (0, 1):
            raise BrokerError(
                "scope_denied",
                f"Owner mirror {mirror_dir} failed inspecting local {cfg_label} config",
            )
        if cfg_proc.returncode == 0 and cfg_proc.stdout.strip():
            raise BrokerError(
                "scope_denied",
                f"Owner mirror {mirror_dir} contains forbidden local {cfg_label} rewrite config",
            )


def _is_safe_branch_name(branch: str) -> bool:
    return (
        bool(_SAFE_BRANCH_NAME_RE.fullmatch(branch))
        and ".." not in branch
        and not branch.startswith("/")
        and not branch.endswith("/")
        and "//" not in branch
    )


class BrokerError(RuntimeError):
    """Fail-closed owner broker error mapping to §5.2 error codes."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        super().__init__(message)


@dataclass
class EmployeeBrokerContext:
    """Owner-side per-employee runtime bindings for `OwnerKeyBroker`."""

    employee: str
    employee_id: str
    employee_dir: Path
    decisions_path: Path
    suspension_path: Path
    settings: Settings
    provider_client_factory: Callable[[str, int, threading.Event], tuple[Any, Callable[[], None] | None]]
    canary_values: tuple[str, ...] = ()
    canary_paths: tuple[Path, ...] = ()
    git_mirror_dir: Path | None = None
    github_app_id: str = ""
    github_installation_id: str = ""
    github_private_key_pem: bytes | None = None
    github_api_base: str = "https://api.github.com"
    revocation_client: RevocationHttpClient | None = None
    offboarded_ids_path: Path | None = None
    records_dir: Path | None = None
    git_push_runner: Callable[[Path, list[str], dict[str, str], threading.Event], tuple[int, str]] | None = None
    owner_uid: int | None = None
    owner_arm_state_path: Path | None = None
    github_actor_id: int | None = None
    enforce_hire_checks: bool = False
    verify_role_pack: bool = True


@dataclass
class _EmployeeSyncState:
    state_lock: threading.Lock = field(default_factory=threading.Lock)
    drain_cond: threading.Condition = field(init=False)
    call_serial_lock: threading.Lock = field(default_factory=threading.Lock)
    susp_write_lock: threading.Lock = field(default_factory=threading.Lock)
    admission_state: str = "active"  # "active" | "suspended" | "offboarding" | "offboarded"
    lifecycle_gen: int = 1
    offboarding_sealed: bool = False
    in_flight: dict[str, Callable[[], None]] = field(default_factory=dict)
    task_in_flight_reads: dict[str, dict[str, Callable[[], None]]] = field(default_factory=dict)
    active_writes: dict[str, int] = field(default_factory=dict)
    task_write_epoch: dict[str, int] = field(default_factory=dict)
    mirror_locks: dict[str, threading.Lock] = field(default_factory=dict)
    last_suspended_count: int = 0
    last_suspended_since: int | None = None

    def __post_init__(self) -> None:
        self.drain_cond = threading.Condition(self.state_lock)


def _employee_model_messages(messages: Any, pack: Any) -> list[dict[str, Any]]:
    """E7: check the employee's request, then rebuild it so only the signed prompt is a system message.

    Also refuses a pack whose signed prompt the outbound secret filter would change: what the broker
    checked must be exactly what the provider receives.
    """
    from ..employees.role_pack import employee_static_prompt
    from ..employees.role_pack_runtime import employee_model_messages
    from ..employees.role_pack_tree import RolePackError

    try:
        out = employee_model_messages(messages, pack)
    except RolePackError as exc:
        raise BrokerError("bad_request", f"Model request refused: {exc}") from exc
    static = employee_static_prompt(pack)
    if redact_messages([{"role": "system", "content": static}])[0]["content"] != static:
        raise BrokerError("invalid_signature", "The signed role pack holds text the secret filter would mask")
    return out


def _contains_canary(obj: Any, canaries: tuple[str, ...], canary_paths: tuple[Path, ...] = ()) -> str | None:
    det = detect_canary_in_action(payload=obj, canary_values=canaries, canary_paths=canary_paths)
    if det.hit:
        return det.canary_id or det.kind or "canary"
    return None


def _parse_positive_int(val: Any, field: str) -> int:
    if type(val) is not int or val <= 0:
        raise BrokerError("bad_request", f"{field} must be a positive integer")
    return val


def _mint_github_app_jwt(app_id: str, private_key_pem: bytes, *, now: int | None = None) -> str:
    ts = int(time.time()) if now is None else int(now)
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode("utf-8")).rstrip(b"=")
    pld = base64.urlsafe_b64encode(
        json.dumps({"iat": ts - 30, "exp": ts + 540, "iss": str(app_id)}).encode("utf-8")
    ).rstrip(b"=")
    signing_input = hdr + b"." + pld
    priv = serialization.load_pem_private_key(private_key_pem, password=None)
    sig = priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    sig_b64 = base64.urlsafe_b64encode(sig).rstrip(b"=")
    return (signing_input + b"." + sig_b64).decode("ascii")


def _github_permissions_for_action(action: str) -> dict[str, str]:
    if action == "github_read":
        return {"contents": "read", "issues": "read", "pull_requests": "read"}
    if action in ("github_comment", "github_pr_reply"):
        return {"contents": "read", "issues": "write", "pull_requests": "read"}
    if action in ("github_pr", "github_request_review"):
        return {"contents": "read", "issues": "read", "pull_requests": "write"}
    if action == "git_push":
        return {"contents": "write", "issues": "read", "pull_requests": "read"}
    raise BrokerError("scope_denied", f"Disallowed GitHub connector action: {action!r}")


def _abort_http_conn(conn: http.client.HTTPConnection) -> None:
    sock = getattr(conn, "sock", None)
    if sock is not None:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
    try:
        conn.close()
    except OSError:
        pass


_PR_COMMENT_EDITS_GRAPHQL = """
query PRCommentEdits($owner: String!, $name: String!, $number: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      state
      isDraft
      headRefName
      author { ... on User { databaseId } ... on Bot { databaseId } }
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
            nodes { editor { ... on User { databaseId } ... on Bot { databaseId } } }
          }
        }
      }
    }
  }
}
""".strip()


_ISSUE_READ_EDITS_GRAPHQL = """
query IssueReadEdits($owner: String!, $name: String!, $number: Int!, $after: String) {
  repository(owner: $owner, name: $name) {
    issue(number: $number) {
      number
      title
      body
      updatedAt
      author { ... on User { databaseId } ... on Bot { databaseId } }
      userContentEdits(first: 100) {
        pageInfo { hasNextPage }
        nodes { editor { ... on User { databaseId } ... on Bot { databaseId } } }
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
            nodes { editor { ... on User { databaseId } ... on Bot { databaseId } } }
          }
        }
      }
    }
  }
}
""".strip()


def _assert_own_open_draft_pr(
    pr_obj: Any,
    *,
    expected_actor_id: int,
    employee_slug: str,
    graphql: bool = False,
    message: str = "PR comment reads restricted to own open draft PR on employee branch",
) -> None:
    """Ensure a GitHub PR object (REST or GraphQL) is an open draft PR authored by the employee on an employee branch."""
    if not isinstance(pr_obj, dict):
        raise BrokerError("scope_denied", message)
    if graphql:
        state_val = str(pr_obj.get("state") or "").upper()
        is_draft = pr_obj.get("isDraft") is True
        author_obj = pr_obj.get("author")
        author_id = author_obj.get("databaseId") if isinstance(author_obj, dict) else None
        head_ref = pr_obj.get("headRefName")
    else:
        state_val = str(pr_obj.get("state") or "").upper()
        is_draft = pr_obj.get("draft") is True
        user_obj = pr_obj.get("user")
        author_id = user_obj.get("id") if isinstance(user_obj, dict) else None
        head_obj = pr_obj.get("head")
        head_ref = (
            head_obj.get("ref")
            if isinstance(head_obj, dict)
            else (head_obj if isinstance(head_obj, str) else "")
        )
    if (
        state_val != "OPEN"
        or not is_draft
        or author_id != expected_actor_id
        or not isinstance(head_ref, str)
        or not head_ref.startswith(f"atlas/{employee_slug}/")
        or not _is_safe_branch_name(head_ref)
    ):
        raise BrokerError("scope_denied", message)


def _has_next_link(link_header: str | None, api_base: str) -> bool:
    """Return True if RFC 8288 `Link` header contains `rel="next"`, failing closed on cross-origin URLs."""
    if not link_header or not isinstance(link_header, str):
        return False
    base_parts = urllib.parse.urlsplit(api_base)
    base_scheme = base_parts.scheme.lower()
    base_host = (base_parts.hostname or "").lower()
    base_port = base_parts.port or (443 if base_scheme == "https" else 80)
    for part in link_header.split(","):
        m = re.match(r"^\s*<([^>]+)>\s*;(.*)$", part.strip())
        if m is None:
            continue
        raw_url, params = m.group(1).strip(), m.group(2)
        if not re.search(r'(?:^|;)\s*rel\s*=\s*"?next"?(?:\s|$|;)', params, re.IGNORECASE):
            continue
        target = urllib.parse.urlsplit(raw_url)
        t_scheme = target.scheme.lower()
        t_host = (target.hostname or "").lower()
        t_port = target.port or (443 if t_scheme == "https" else 80)
        if t_scheme != base_scheme or t_host != base_host or t_port != base_port:
            raise BrokerError("internal_error", "Refusing cross-origin pagination Link header")
        return True
    return False


def _cancellable_http_json_with_headers(
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
    close_holder: list[Callable[[], None]] | None = None,
    cancel_ev: threading.Event | None = None,
) -> tuple[int, Any, dict[str, str]]:
    """Execute one HTTP/HTTPS JSON request with immediate cross-thread socket cancellation."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise BrokerError("internal_error", f"Unsupported GitHub API URL: {url!r}")
    host = parts.hostname
    port = parts.port or (443 if parts.scheme == "https" else 80)
    req_target = parts.path or "/"
    if parts.query:
        req_target = f"{req_target}?{parts.query}"
    conn: http.client.HTTPConnection
    if parts.scheme == "https":
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    closer = lambda: _abort_http_conn(conn)
    if close_holder is not None:
        close_holder.append(closer)
    body_bytes = json.dumps(payload).encode("utf-8") if payload is not None else None
    try:
        if cancel_ev is not None and cancel_ev.is_set():
            raise BrokerError("suspended", "Connector HTTP request cancelled")
        conn.connect()
        if cancel_ev is not None and cancel_ev.is_set():
            raise BrokerError("suspended", "Connector HTTP request cancelled")
        conn.request(method, req_target, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        data = json.loads(raw.decode("utf-8")) if raw else {}
        return int(resp.status), data, resp_headers
    except BrokerError:
        raise
    except (OSError, http.client.HTTPException, ValueError) as exc:
        if cancel_ev is not None and cancel_ev.is_set():
            raise BrokerError("suspended", "Connector HTTP request cancelled") from exc
        raise BrokerError("internal_error", mask_everything(f"GitHub API transport error: {exc}")) from exc
    finally:
        if close_holder is not None:
            try:
                close_holder.remove(closer)
            except ValueError:
                pass
        try:
            conn.close()
        except OSError:
            pass


def _cancellable_http_json(
    method: str,
    url: str,
    *,
    headers: dict[str, str],
    payload: dict[str, Any] | None = None,
    timeout: float = 10.0,
    close_holder: list[Callable[[], None]] | None = None,
    cancel_ev: threading.Event | None = None,
) -> tuple[int, Any]:
    """Execute one HTTP/HTTPS JSON request with immediate cross-thread socket cancellation."""
    status, data, _hdrs = _cancellable_http_json_with_headers(
        method,
        url,
        headers=headers,
        payload=payload,
        timeout=timeout,
        close_holder=close_holder,
        cancel_ev=cancel_ev,
    )
    return status, data


@dataclass(frozen=True)
class _DecimalPrice:
    """Exact-Decimal model pricing compatible with `usage.decimal_cost`."""

    input: Decimal
    cached_input: Decimal
    output: Decimal
    cache_write: Decimal | None = None


def _effective_settings_from_hire(base: Settings, hire_env: dict[str, Any]) -> tuple[Settings, Decimal]:
    """Bind model, exact Decimal ModelPrice, and budget strictly from signed hire decision."""
    payload = hire_env["payload"]
    prices = payload["model_price_usd"]
    signed_price = _DecimalPrice(
        input=Decimal(str(prices["input"])),
        cached_input=Decimal(str(prices["cached_input"])),
        output=Decimal(str(prices["output"])),
        cache_write=Decimal(str(prices["cache_write"])) if prices.get("cache_write") is not None else None,
    )
    signed_budget = Decimal(str(payload["monthly_budget_usd"]))
    eff_settings = base.model_copy(
        update={
            "model": str(payload["model"]),
            "lifecycle": base.lifecycle.model_copy(
                update={"monthly_budget_usd": float(signed_budget), "budget_auto_rearm": False}
            ),
            "employee": base.employee.model_copy(
                update={
                    "enabled": True,
                    "model_price_usd": signed_price,
                }
            ),
        }
    )
    return eff_settings, signed_budget


class _OneShotAskpassPipe:
    """Pass an installation token once to `GIT_ASKPASS` strictly via an inherited pipe fd (§7.3.5)."""

    def __init__(self, token: str, *, staging_dir: Path) -> None:
        self.token = token
        staging_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(staging_dir, 0o700)
        self._dir = Path(tempfile.mkdtemp(prefix=".ask-", dir=staging_dir))
        os.chmod(self._dir, 0o700)
        self.script_path = self._dir / "askpass.py"
        self.read_fd: int = -1
        self.script_path.write_text(
            (
                f"#!{sys.executable}\n"
                "import os, sys\n"
                "prompt = sys.argv[1].lower() if len(sys.argv) > 1 else ''\n"
                "if 'username' in prompt:\n"
                "    sys.stdout.write('x-access-token\\n')\n"
                "    sys.exit(0)\n"
                "fd = int(os.environ['ATLAS_ASKPASS_FD'])\n"
                "chunks = []\n"
                "while True:\n"
                "    chunk = os.read(fd, 8192)\n"
                "    if not chunk:\n"
                "        break\n"
                "    chunks.append(chunk)\n"
                "os.close(fd)\n"
                "sys.stdout.write(b''.join(chunks).decode('utf-8') + '\\n')\n"
            ),
            encoding="utf-8",
        )
        os.chmod(self.script_path, 0o700)

    def __enter__(self) -> _OneShotAskpassPipe:
        r_fd, w_fd = os.pipe()
        try:
            os.set_inheritable(r_fd, False)
            data = self.token.encode("utf-8")
            view = memoryview(data)
            written = 0
            while written < len(data):
                n = os.write(w_fd, view[written:])
                if n <= 0:
                    raise OSError("Short write to askpass pipe")
                written += n
        except BaseException:
            try:
                os.close(r_fd)
            except OSError:
                pass
            raise
        finally:
            try:
                os.close(w_fd)
            except OSError:
                pass
        self.read_fd = r_fd
        return self

    def close_parent_fd(self) -> None:
        if self.read_fd >= 0:
            fd = self.read_fd
            self.read_fd = -1
            try:
                os.close(fd)
            except OSError:
                pass

    def __exit__(self, *_exc) -> None:
        self.close_parent_fd()
        shutil.rmtree(self._dir, ignore_errors=True)


class OwnerKeyBroker(BrokerClient, BrokerHook):
    """Owner-side key broker mediating model calls, GitHub leases/pushes, and L2 offboard drain."""

    def __init__(
        self,
        *,
        control_dir: Path,
        task_starts: TaskStartsStore,
        lease_store: LeaseStore,
        verifier: DecisionVerifier,
        suspension_store: EmployeeSuspensionStore,
        mirrors_root: Path | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.control_dir = Path(control_dir)
        self.task_starts = task_starts
        self.lease_store = lease_store
        self.verifier = verifier
        self.suspension_store = suspension_store
        self.mirrors_root = Path(mirrors_root) if mirrors_root is not None else (self.control_dir / "git-mirrors")
        self.clock = clock
        self._reg_lock = threading.Lock()
        self._contexts: dict[str, EmployeeBrokerContext] = {}
        self._states: dict[str, _EmployeeSyncState] = {}

    def register_employee(self, ctx: EmployeeBrokerContext) -> None:
        with self._reg_lock:
            self._contexts[ctx.employee_id] = ctx
            st = self._states.setdefault(ctx.employee_id, _EmployeeSyncState())
        try:
            susp = self.suspension_store.read_authoritative(
                employee=ctx.employee,
                employee_id=ctx.employee_id,
                employee_suspension_path=ctx.suspension_path,
                expected_owner_uid=ctx.owner_uid,
            )
        except Exception:  # noqa: BLE001
            susp = None
        if susp is not None and not susp.fail_closed:
            with st.state_lock:
                st.lifecycle_gen = max(st.lifecycle_gen, int(susp.count) + 1)
                if susp.suspended and st.admission_state == "active":
                    st.admission_state = "suspended"

    def current_lifecycle_gen(self, employee_id: str) -> int:
        st = self._get_state(employee_id)
        with st.state_lock:
            return st.lifecycle_gen

    def _get_context(self, employee_id: str) -> EmployeeBrokerContext:
        with self._reg_lock:
            ctx = self._contexts.get(employee_id)
        if ctx is None:
            raise BrokerError("unapproved_task", f"Unknown employee_id: {employee_id}")
        return ctx

    def _get_state(self, employee_id: str) -> _EmployeeSyncState:
        with self._reg_lock:
            st = self._states.get(employee_id)
        if st is None:
            raise BrokerError("unapproved_task", f"Unknown employee_id: {employee_id}")
        return st

    def _resolve_task_context(self, task_id: str) -> tuple[TaskStartRecord, EmployeeBrokerContext, _EmployeeSyncState]:
        task = self.task_starts.get(task_id)
        if task is None:
            raise BrokerError("unapproved_task", f"Unknown or unapproved task_id: {task_id!r}")
        return task, self._get_context(task.employee_id), self._get_state(task.employee_id)

    def _arm_state_path(self, ctx: EmployeeBrokerContext) -> Path:
        return ctx.owner_arm_state_path or (self.control_dir / "arm-state" / f"{ctx.employee_id}.json")

    def _verify_broker_tripwire_state(
        self, ctx: EmployeeBrokerContext, susp: SignedSuspensionRecord, armed_seq: int
    ) -> str:
        """Enforce fail-closed tripwire token (with owner arm_nonce), latch, and events.jsonl checks."""
        latch = ctx.employee_dir / "work" / LATCH_FILENAME
        try:
            os.lstat(latch)
            raise BrokerError("suspended", f"Unacknowledged tripwire latch present: {latch}")
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise BrokerError("suspended", f"Cannot check tripwire latch: {exc}") from exc

        owner_uid = os.geteuid() if ctx.owner_uid is None else int(ctx.owner_uid)
        arm_state_p = self._arm_state_path(ctx)
        tw_res = verify_tripwire_token(
            ctx.employee_dir / "tripwire" / "armed",
            owner_keys_path=self.verifier.owner_keys_path(),
            expected_owner_uid=owner_uid,
            employee_id=ctx.employee_id,
            expected_seq=armed_seq,
            expected_suspension_count=susp.count,
            owner_arm_state_path=arm_state_p,
            require_arm_state=True,
        )
        if not tw_res.ok:
            raise BrokerError("suspended", f"Tripwire arm token check failed ({tw_res.code}): {tw_res.detail}")

        events_path = ctx.employee_dir / "tripwire" / EVENTS_FILENAME
        try:
            scan = read_tripwire_events(
                events_path,
                acknowledged_hashes=frozenset(susp.acknowledged_tripwire_hashes),
            )
        except OSError as exc:
            raise BrokerError("suspended", f"Cannot read tripwire events: {exc}") from exc
        if scan.triggered:
            raise BrokerError(
                "suspended",
                f"Unacknowledged tripwire events detected (tripwires={len(scan.tripwires)} malformed={len(scan.malformed)})",
            )
        live_nonce = read_owner_arm_nonce(
            arm_state_p,
            expected_employee_id=ctx.employee_id,
            expected_seq=armed_seq,
            expected_suspension_count=susp.count,
        )
        return live_nonce or ""

    def _verify_post_suspension_resume(
        self,
        chain: list[dict[str, Any]],
        eff: EffectiveDecisionState,
        susp: SignedSuspensionRecord,
        st: _EmployeeSyncState,
        *,
        now_int: int,
        require_unexpired: bool,
    ) -> None:
        if susp.count <= 0 or susp.suspended or eff.latest_hire is None:
            return
        hire_seq = int(eff.latest_hire["seq"])
        resumes = [e for e in chain if int(e["seq"]) > hire_seq and e["kind"] == "resume"]
        if not resumes:
            raise BrokerError("suspended", "Post-suspension resume requires a signed resume decision envelope")
        latest_resume = resumes[-1]
        pld = latest_resume.get("payload") or {}
        res_count = int(pld.get("resumes_suspension_count", -1))
        if res_count != susp.count:
            raise BrokerError(
                "stale_resume",
                f"Latest resume decision targets suspension count {res_count}, expected {susp.count}",
            )
        expected_since: int | None = None
        if st.last_suspended_count == susp.count and st.last_suspended_since is not None:
            expected_since = st.last_suspended_since
        else:
            for hist in reversed(susp.history):
                if isinstance(hist, dict) and hist.get("count") == susp.count and hist.get("since") is not None:
                    expected_since = int(hist["since"])
                    break
        if expected_since is not None and int(pld.get("resumes_since", -1)) != int(expected_since):
            raise BrokerError(
                "stale_resume",
                f"Latest resume decision resumes_since={pld.get('resumes_since')} != suspended since={expected_since}",
            )
        if require_unexpired:
            if latest_resume.get("valid_until") is None or now_int >= int(latest_resume["valid_until"]):
                raise BrokerError("suspended", "Latest resume decision envelope has expired")

    def _verify_active_decisions_and_suspension(
        self, ctx: EmployeeBrokerContext, st: _EmployeeSyncState
    ) -> tuple[EffectiveDecisionState, Settings, Decimal]:
        susp: SignedSuspensionRecord = self.suspension_store.read_authoritative(
            employee=ctx.employee,
            employee_id=ctx.employee_id,
            employee_suspension_path=ctx.suspension_path,
            expected_owner_uid=ctx.owner_uid,
        )
        if susp.fail_closed or susp.suspended:
            raise BrokerError("suspended", f"Employee is suspended: {susp.reason}")
        st.lifecycle_gen = max(st.lifecycle_gen, int(susp.count) + 1)

        now_int = int(self.clock())
        res, chain = self.verifier.load_and_verify_decisions_file(ctx.decisions_path, now=now_int)
        if not res.ok:
            raise BrokerError("invalid_signature", f"Decision chain verification failed ({res.code}): {res.detail}")
        latest_hire_ts = max((int(e["issued_at"]) for e in chain if e["kind"] == "hire"), default=0)
        tasks_completed = self.task_starts.count_completed_probation_tasks(
            ctx.employee_id, since_ts=float(latest_hire_ts)
        )
        eff = self.verifier.evaluate_effective_state(
            chain,
            now=now_int,
            offboarded_ids_path=ctx.offboarded_ids_path,
            records_dir=ctx.records_dir,
            owner_verified_tasks_completed=tasks_completed,
            owner_verified_suspensions_since_hire=susp.count,
        )
        if not eff.ok or eff.status != "active" or eff.latest_hire is None:
            code = "suspended" if eff.status in ("suspended", "offboarded", "stopped") else eff.code
            raise BrokerError(code, eff.detail or f"Employee status is {eff.status}")
        if st.admission_state != "active" or st.offboarding_sealed:
            raise BrokerError("suspended", f"Broker admission state is {st.admission_state}")

        self._verify_post_suspension_resume(chain, eff, susp, st, now_int=now_int, require_unexpired=False)

        armed_seq = max(
            (int(e["seq"]) for e in chain if e["kind"] in ("hire", "resume")),
            default=int(eff.latest_hire["seq"]),
        )
        self._verify_broker_tripwire_state(ctx, susp, armed_seq)

        eff_settings, signed_budget_dec = _effective_settings_from_hire(ctx.settings, eff.latest_hire)
        budget_cap = eff.monthly_budget_usd if eff.monthly_budget_usd > Decimal("0") else signed_budget_dec
        eff_settings = eff_settings.model_copy(
            update={
                "lifecycle": eff_settings.lifecycle.model_copy(
                    update={"monthly_budget_usd": float(budget_cap), "budget_auto_rearm": False}
                )
            }
        )
        return eff, eff_settings, budget_cap

    def _mark_suspended_unlocked(self, st: _EmployeeSyncState) -> list[Callable[[], None]]:
        if st.admission_state not in ("offboarding", "offboarded"):
            st.admission_state = "suspended"
        st.lifecycle_gen += 1
        return list(st.in_flight.values())

    def _persist_suspension(
        self, ctx: EmployeeBrokerContext, st: _EmployeeSyncState, *, reason: str, trigger: str
    ) -> SignedSuspensionRecord:
        with st.susp_write_lock:
            arm_path = self._arm_state_path(ctx)
            if arm_path.exists() or arm_path.is_symlink():
                try:
                    owner_invalidate_suspensions_on_enospc([arm_path])
                except OSError:
                    pass
            current = self.suspension_store.read_authoritative(
                employee=ctx.employee,
                employee_id=ctx.employee_id,
                employee_suspension_path=ctx.suspension_path,
                expected_owner_uid=ctx.owner_uid,
            )
            inc = (
                1
                if (
                    not current.suspended
                    or current.fail_closed
                    or current.trigger != trigger
                    or current.reason != reason
                )
                else 0
            )
            next_count = max(1, current.count + inc)
            since_ts = int(self.clock())
            self.suspension_store.write_state(
                employee=ctx.employee,
                employee_id=ctx.employee_id,
                employee_suspension_path=ctx.suspension_path,
                suspended=True,
                since=since_ts,
                reason=reason,
                by="trigger",
                trigger=trigger,
                count=next_count,
                decision_seq=current.decision_seq,
            )
            st.last_suspended_count = next_count
            st.last_suspended_since = since_ts
            return self.suspension_store.read_authoritative(
                employee=ctx.employee,
                employee_id=ctx.employee_id,
                employee_suspension_path=ctx.suspension_path,
                expected_owner_uid=ctx.owner_uid,
            )

    def startup_reconcile_usage(self, employee_id: str) -> None:
        """Reconcile any leftover `pending_call` after broker crash before accepting `hello` (§6.4)."""
        ctx = self._get_context(employee_id)
        st = self._get_state(employee_id)
        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        self.lease_store.recover_and_revoke_all(revocation_client=rev_client, employee_id=employee_id)

        unreconciled_cid: str | None = None
        integrity_err: tuple[str, str] | None = None
        handles: list[Callable[[], None]] = []
        with st.state_lock:
            try:
                u_state = usage.read_usage_state_checked(ctx.settings)
                if u_state is not None:
                    pending = dict(u_state.get("pending_calls") or {})
                    folder = ctx.settings.state_dir / "usage"
                    for cid, entry in pending.items():
                        ym = str(entry.get("ym") or "")
                        mfile = folder / f"{ym}.jsonl"
                        found = False
                        if mfile.exists():
                            rows, _cnt, _dig = usage.strict_parse_usage_month(
                                mfile, expected_month_state=u_state["months"].get(ym)
                            )
                            if rows and rows[-1].get("call_id") == cid:
                                found = True
                        if found:
                            usage.reconcile_pending_call(
                                ctx.settings,
                                call_id=cid,
                                book_conservative=False,
                                owner_reason="startup_recovered_trailing_jsonl_row",
                            )
                        else:
                            unreconciled_cid = cid
                            handles = self._mark_suspended_unlocked(st)
                            break
            except usage.UsageIntegrityError as exc:
                integrity_err = (exc.code, exc.detail)
                handles = self._mark_suspended_unlocked(st)

        if integrity_err is not None:
            self._finalize_suspension(
                ctx,
                st,
                handles=handles,
                reason=f"Startup usage integrity failure ({integrity_err[0]}): {integrity_err[1]}",
                trigger="budget",
            )
            return

        if unreconciled_cid is not None:
            self._finalize_suspension(
                ctx,
                st,
                handles=handles,
                reason=f"Unreconciled model call {unreconciled_cid} from previous broker crash",
                trigger="broker-crash-unreconciled-call",
            )

    def verify_hello_admission(self, employee_id: str) -> dict[str, Any]:
        """Run startup crash recovery + verification and build signed `hello_ack` body for `on_hello`."""
        self.startup_reconcile_usage(employee_id)
        ctx = self._get_context(employee_id)
        st = self._get_state(employee_id)
        now_int = int(self.clock())
        susp = self.suspension_store.read_authoritative(
            employee=ctx.employee,
            employee_id=ctx.employee_id,
            employee_suspension_path=ctx.suspension_path,
            expected_owner_uid=ctx.owner_uid,
        )
        if susp.fail_closed:
            raise BrokerError("invalid_signature", f"Invalid owner suspension state: {susp.reason}")
        with st.state_lock:
            st.lifecycle_gen = max(st.lifecycle_gen, int(susp.count) + 1)
        res, chain = self.verifier.load_and_verify_decisions_file(ctx.decisions_path, now=now_int)
        if not res.ok:
            raise BrokerError("invalid_signature", f"Decision chain verification failed ({res.code}): {res.detail}")
        latest_hire_ts = max((int(e["issued_at"]) for e in chain if e["kind"] == "hire"), default=0)
        tasks_completed = self.task_starts.count_completed_probation_tasks(
            ctx.employee_id, since_ts=float(latest_hire_ts)
        )
        eff = self.verifier.evaluate_effective_state(
            chain,
            now=now_int,
            offboarded_ids_path=ctx.offboarded_ids_path,
            records_dir=ctx.records_dir,
            owner_verified_tasks_completed=tasks_completed,
            owner_verified_suspensions_since_hire=susp.count,
        )
        if eff.status == "offboarded":
            with st.state_lock:
                st.admission_state = "offboarded"
            return {
                "protocol_version": 1,
                "employee": ctx.employee,
                "employee_id": ctx.employee_id,
                "status": "offboarded",
                "signed_state": susp.to_dict(),
            }
        arm_nonce = ""
        if not susp.suspended:
            reason = ""
            if not eff.ok or eff.status != "active" or eff.latest_hire is None:
                reason = eff.detail or f"Employee status is {eff.status}"
            else:
                armed_seq = max(
                    (int(e["seq"]) for e in chain if e["kind"] in ("hire", "resume")),
                    default=int(eff.latest_hire["seq"]),
                )
                try:
                    self._verify_post_suspension_resume(
                        chain, eff, susp, st, now_int=now_int, require_unexpired=False
                    )
                    arm_nonce = self._verify_broker_tripwire_state(ctx, susp, armed_seq)
                except BrokerError as exc:
                    reason = str(exc)
            if reason:
                with st.state_lock:
                    handles = self._mark_suspended_unlocked(st)
                susp = self._finalize_suspension(ctx, st, handles=handles, reason=reason, trigger="startup-gate")
        return {
            "protocol_version": 1,
            "employee": ctx.employee,
            "employee_id": ctx.employee_id,
            "autonomy_level": eff.autonomy_level if (not susp.suspended and eff.ok) else "probation",
            "arm_nonce": arm_nonce if not susp.suspended else "",
            "signed_state": susp.to_dict(),
        }

    def _get_mirror_lock(self, st: _EmployeeSyncState, repo: str) -> threading.Lock:
        with st.state_lock:
            lock = st.mirror_locks.get(repo)
            if lock is None:
                lock = threading.Lock()
                st.mirror_locks[repo] = lock
            return lock

    def _sweep_cached_read_leases(
        self,
        ctx: EmployeeBrokerContext,
        *,
        rev_client: RevocationHttpClient,
        task_id: str | None = None,
        expired_only: bool = False,
    ) -> None:
        first_err: Exception | None = None
        try:
            lids = self.lease_store.cached_read_lease_ids(
                employee_id=ctx.employee_id,
                task_id=task_id,
                expired_only=expired_only,
                now=self.clock(),
            )
        except Exception as exc:  # noqa: BLE001
            raise BrokerError(
                "internal_error", f"Failed querying cached read leases: {mask_everything(str(exc))}"
            ) from exc
        for lid in lids:
            try:
                self.lease_store.revoke_lease_verified_401(lid, revocation_client=rev_client)
            except Exception as exc:  # noqa: BLE001
                if first_err is None:
                    first_err = exc
        if first_err is not None:
            raise BrokerError(
                "internal_error", f"Failed revoking cached read lease(s): {mask_everything(str(first_err))}"
            ) from first_err

    def _cancel_task_reads_unlocked(
        self, st: _EmployeeSyncState, task_id: str, *, prune_if_idle: bool = False
    ) -> list[Callable[[], None]]:
        cancel_reads = list(st.task_in_flight_reads.pop(task_id, {}).values())
        if cancel_reads:
            st.task_write_epoch[task_id] = st.task_write_epoch.get(task_id, 0) + 1
        elif prune_if_idle and st.active_writes.get(task_id, 0) == 0:
            st.task_write_epoch.pop(task_id, None)
        return cancel_reads

    @staticmethod
    def _invoke_cancel_handles(handles: list[Callable[[], None]]) -> None:
        for cancel in handles:
            try:
                cancel()
            except Exception:  # noqa: BLE001
                pass

    def _verify_hired_role_pack(self, ctx: EmployeeBrokerContext, eff: Any) -> Any:
        """The installed role pack, checked against the hire in the chain the broker just verified (E7).

        Runs on every broker surface whether or not `hire.json` exists: a missing hire record must
        never skip the pack. Returns the `VerifiedRolePack`, or None when the owner turned the
        check off for this context (tests only).
        """
        if not ctx.verify_role_pack:
            return None
        from ..employees.role_pack import verify_and_load_role_pack
        from ..employees.role_pack_tree import RolePackError, control_group_gid

        sha = str(((eff.latest_hire or {}).get("payload") or {}).get("role_pack_sha256") or "")
        if not sha:
            raise BrokerError("invalid_signature", "The signed hire names no role pack")
        try:
            return verify_and_load_role_pack(
                ctx.employee_dir / "control" / "role-pack",
                owner_keys_path=self.verifier.owner_keys_path(),
                expected_owner_uid=ctx.owner_uid,
                expected_manifest_sha256=sha,
                now=int(self.clock()),
                mounted=True,
                expected_gid=control_group_gid(ctx.employee),
            )
        except RolePackError as exc:
            raise BrokerError("invalid_signature", f"Role pack refused ({exc.code}): {exc}") from exc

    def _enforce_broker_hire_checks(
        self,
        ctx: EmployeeBrokerContext,
        eff_settings: Settings,
        eff: Any,
        *,
        surface: str,
        target: str | None = None,
    ) -> Any:
        """Role pack first (always), then the full pre-action gate when there is a hire record.

        Returns the verified role pack (None when the check is turned off for tests).
        """
        pack = self._verify_hired_role_pack(ctx, eff)
        hire_json = ctx.employee_dir / "control" / "hire.json"
        if not ctx.enforce_hire_checks and not hire_json.exists():
            return pack
        susp = self.suspension_store.read_authoritative(
            employee=ctx.employee,
            employee_id=ctx.employee_id,
            employee_suspension_path=ctx.suspension_path,
            expected_owner_uid=ctx.owner_uid,
        )
        if susp.fail_closed or susp.suspended:
            raise BrokerError("suspended", f"Employee is suspended: {susp.reason}")
        gate = check_employee_action(
            surface=surface,
            settings=eff_settings,
            control_dir=ctx.employee_dir / "control",
            owner_keys_path=self.verifier.owner_keys_path(),
            tripwire_dir=ctx.employee_dir / "tripwire",
            work_dir=ctx.employee_dir / "work",
            suspension_store=self.suspension_store,
            offboarded_ids_path=ctx.offboarded_ids_path,
            records_dir=ctx.records_dir,
            expected_owner_uid=ctx.owner_uid,
            owner_arm_state_path=self._arm_state_path(ctx),
            verify_tripwire=False,
            decisions_path=ctx.decisions_path,
            verify_role_pack=False,  # verified above; the gate must see the same hire's pack
            expected_role_pack_sha256=(
                str(((eff.latest_hire or {}).get("payload") or {}).get("role_pack_sha256") or "")
                if pack is not None
                else None
            ),
            expected_latest_hire=dict(eff.latest_hire or {}) if pack is not None else None,
            expected_effective_state=eff,
            task_counter=lambda eid, since_ts: self.task_starts.count_completed_probation_tasks(
                eid, since_ts=float(since_ts)
            ),
            owner_verified_suspensions_since_hire=susp.count,
            target=target,
            now=int(self.clock()),
        )
        if not gate.allowed:
            code = (
                "scope_denied"
                if gate.code in ("target_out_of_scope", "host_denied")
                else "invalid_signature"
                if gate.code.startswith("role_pack")
                else ("budget_exceeded" if "budget" in gate.code else gate.code)
            )
            raise BrokerError(code, gate.detail)
        return pack

    def _finalize_suspension(
        self,
        ctx: EmployeeBrokerContext,
        st: _EmployeeSyncState,
        *,
        handles: list[Callable[[], None]],
        reason: str,
        trigger: str,
    ) -> SignedSuspensionRecord:
        self._invoke_cancel_handles(handles)
        if trigger == "canary":
            tw_dir = ctx.employee_dir / "tripwire"
            wk_dir = ctx.employee_dir / "work"
            if tw_dir.is_dir() and wk_dir.is_dir():
                try:
                    trigger_local_tripwire(
                        tripwire_dir=tw_dir,
                        work_dir=wk_dir,
                        trigger="canary",
                        detail=redact_canary_text(reason, ctx.canary_values),
                        owner_arm_state_path=self._arm_state_path(ctx),
                        now=int(self.clock()),
                    )
                except Exception:  # noqa: BLE001 - never block signed broker suspension persistence
                    pass
        persist_err: BaseException | None = None
        stop_err: BaseException | None = None
        revoke_err: BaseException | None = None
        susp: SignedSuspensionRecord | None = None
        try:
            susp = self._persist_suspension(ctx, st, reason=reason, trigger=trigger)
        except BaseException as exc:  # noqa: BLE001
            persist_err = exc
        finally:
            rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
            try:
                self.task_starts.stop_employee_active_tasks(ctx.employee_id, finished_at=self.clock())
            except Exception as exc:  # noqa: BLE001
                stop_err = exc
            try:
                self.lease_store.cached_read_lease_ids(employee_id=ctx.employee_id)
                self.lease_store.recover_and_revoke_all(revocation_client=rev_client, employee_id=ctx.employee_id)
            except Exception as exc:  # noqa: BLE001
                revoke_err = exc
        if revoke_err is not None or stop_err is not None or persist_err is not None:
            parts: list[str] = []
            if persist_err is not None:
                parts.append(f"suspension persistence failed ({mask_everything(str(persist_err))})")
            if revoke_err is not None:
                parts.append(f"lease revocation failed ({mask_everything(str(revoke_err))})")
            if stop_err is not None:
                parts.append(f"task stop failed ({mask_everything(str(stop_err))})")
            if persist_err is not None and revoke_err is None and stop_err is None:
                raise persist_err
            raise BrokerError("internal_error", f"Suspension cleanup error: {'; '.join(parts)}") from (
                revoke_err or stop_err or persist_err
            )
        assert susp is not None
        return susp

    def suspend_employee(self, employee_id: str, *, reason: str = "Suspended by owner", trigger: str = "owner") -> list[Callable[[], None]]:
        """Non-blocking suspend: acquires ONLY `state_lock`, cancels in-flight, persists suspension, revokes leases."""
        ctx = self._get_context(employee_id)
        st = self._get_state(employee_id)
        with st.state_lock:
            handles = self._mark_suspended_unlocked(st)
        self._finalize_suspension(ctx, st, handles=handles, reason=reason, trigger=trigger)
        return handles

    def resume_employee(self, employee_id: str) -> SignedSuspensionRecord:
        """Verify cleared owner suspension, valid decision chain, and armed tripwire before resuming broker."""
        ctx = self._get_context(employee_id)
        st = self._get_state(employee_id)
        with st.state_lock:
            if st.offboarding_sealed or st.admission_state in ("offboarding", "offboarded"):
                raise BrokerError("suspended", "Cannot resume offboarding or offboarded employee")

        susp = self.suspension_store.read_authoritative(
            employee=ctx.employee,
            employee_id=ctx.employee_id,
            employee_suspension_path=ctx.suspension_path,
            expected_owner_uid=ctx.owner_uid,
        )
        if susp.fail_closed or susp.suspended:
            raise BrokerError("suspended", f"Cannot resume while suspension active: {susp.reason}")

        now_int = int(self.clock())
        res, chain = self.verifier.load_and_verify_decisions_file(ctx.decisions_path, now=now_int)
        if not res.ok:
            raise BrokerError("invalid_signature", f"Decision chain verification failed ({res.code}): {res.detail}")
        latest_hire_ts = max((int(e["issued_at"]) for e in chain if e["kind"] == "hire"), default=0)
        tasks_completed = self.task_starts.count_completed_probation_tasks(
            ctx.employee_id, since_ts=float(latest_hire_ts)
        )
        eff = self.verifier.evaluate_effective_state(
            chain,
            now=now_int,
            offboarded_ids_path=ctx.offboarded_ids_path,
            records_dir=ctx.records_dir,
            owner_verified_tasks_completed=tasks_completed,
            owner_verified_suspensions_since_hire=susp.count,
        )
        if not eff.ok or eff.status != "active" or eff.latest_hire is None:
            raise BrokerError("suspended", eff.detail or f"Employee status is {eff.status}")

        self._verify_post_suspension_resume(chain, eff, susp, st, now_int=now_int, require_unexpired=True)

        armed_seq = max(
            (int(e["seq"]) for e in chain if e["kind"] in ("hire", "resume")),
            default=int(eff.latest_hire["seq"]),
        )
        self._verify_broker_tripwire_state(ctx, susp, armed_seq)

        with st.state_lock:
            if st.offboarding_sealed or st.admission_state in ("offboarding", "offboarded"):
                raise BrokerError("suspended", "Cannot resume offboarding or offboarded employee")
            st.admission_state = "active"
        return susp

    # --- BrokerClient: proxied model calls (§6.3) -----------------------------------------------------------

    def proxy_model_call(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        source: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
    ) -> BrokerModelReply:
        task, ctx, st = self._resolve_task_context(task_id)
        tool_scan_payload = [
            t
            if isinstance(t, dict)
            else {
                "name": getattr(t, "name", ""),
                "description": getattr(t, "description", ""),
                "parameters": getattr(t, "parameters", None),
            }
            for t in tools
        ]
        if (
            _contains_canary(messages, ctx.canary_values, ctx.canary_paths)
            or _contains_canary(tool_scan_payload, ctx.canary_values, ctx.canary_paths)
        ):
            self.suspend_employee(
                ctx.employee_id, reason="Canary string detected in model input", trigger="canary"
            )
            raise BrokerError("suspended", "Canary string detected in model input")

        call_id = f"brk-{uuid.uuid4().hex[:12]}"
        cancel_ev = threading.Event()
        client_close_holder: list[Callable[[], None]] = []

        def _release_client() -> None:
            # Each closer runs once, whoever gets to it first (cancellation, or a call that ends unsent).
            while client_close_holder:
                fn = client_close_holder.pop()
                try:
                    fn()
                except Exception:  # noqa: BLE001
                    pass

        def _cancel_cb() -> None:
            cancel_ev.set()
            _release_client()

        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        pre_suspend_info: tuple[str, str, str, list[Callable[[], None]]] | None = None
        pre_task_cap_err: str | None = None
        task_cap_cancel_handles: list[Callable[[], None]] = []
        post_suspend_info: tuple[str, str, list[Callable[[], None]]] | None = None
        post_task_revoke = False
        post_missing_usage = False
        post_invalidated = False
        out_canary_hit: str | None = None
        canary_handles: list[Callable[[], None]] = []
        reply: LLMResponse | None = None
        call_exc: BaseException | None = None
        wire_refusal: BrokerError | None = None
        employee_static: str | None = None

        with st.call_serial_lock:
            eff_settings: Settings = ctx.settings
            with st.state_lock:
                eff, eff_settings, budget_cap = self._verify_active_decisions_and_suspension(ctx, st)
                pack = self._enforce_broker_hire_checks(ctx, eff_settings, eff, surface="broker")
                if pack is not None:
                    messages = _employee_model_messages(messages, pack)
                    employee_static = str(messages[0]["content"])
                if eff.budget_widening_required:
                    raise BrokerError(
                        "budget_exceeded",
                        "Post-budget suspension resume requires a widening raising monthly_budget_usd or a new month",
                    )
                if lifecycle_gen != st.lifecycle_gen:
                    raise BrokerError(
                        "unapproved_task",
                        f"Task {task_id} lifecycle_gen={lifecycle_gen} does not match current generation {st.lifecycle_gen}",
                    )
                try:
                    task = self.task_starts.validate_active_task(
                        task_id=task_id,
                        session_id=session_id,
                        employee_id=ctx.employee_id,
                        lifecycle_gen=lifecycle_gen,
                        now=self.clock(),
                        increment_step=False,
                    )
                except UnapprovedTaskError as exc:
                    raise BrokerError(exc.code, str(exc)) from exc

                # Ignore employee-supplied model; pin from signed hire record
                model_name = str(eff_settings.model)
                est = estimate_employee_call_cost_usd(eff_settings, messages, tools)
                try:
                    month_spend = usage.employee_month_spend(eff_settings, now=self.clock())
                    t_spend = usage.employee_task_spend(eff_settings, session_id=session_id, since=task.started_at)
                except usage.UsageIntegrityError as exc:
                    pre_suspend_info = (
                        exc.code,
                        f"Usage integrity error ({exc.code}): {exc.detail}",
                        "budget",
                        self._mark_suspended_unlocked(st),
                    )
                else:
                    if budget_cap <= Decimal("0") or month_spend + est > budget_cap:
                        msg = f"Projected monthly spend ${month_spend + est:.4f} exceeds cap ${budget_cap}"
                        pre_suspend_info = (
                            "budget_exceeded",
                            msg,
                            "budget",
                            self._mark_suspended_unlocked(st),
                        )
                    elif t_spend >= task.max_spend_usd:
                        try:
                            self.task_starts.set_status(task_id, "stopped", finished_at=self.clock())
                            task_cap_cancel_handles.extend(self._cancel_task_reads_unlocked(st, task_id))
                            pre_task_cap_err = f"Task {task_id} spend ${t_spend:.4f} reached cap ${task.max_spend_usd}"
                        except Exception as exc:  # noqa: BLE001
                            pre_suspend_info = (
                                "internal_error",
                                f"Failed stopping capped task {task_id}: {mask_everything(str(exc))}",
                                "budget",
                                self._mark_suspended_unlocked(st),
                            )
                    elif t_spend + est > task.max_spend_usd:
                        raise BrokerError(
                            "budget_exceeded", f"Projected task spend exceeds task cap ${task.max_spend_usd}"
                        )
                    else:
                        try:
                            task = self.task_starts.validate_active_task(
                                task_id=task_id,
                                session_id=session_id,
                                employee_id=ctx.employee_id,
                                lifecycle_gen=lifecycle_gen,
                                now=self.clock(),
                                increment_step=True,
                            )
                        except UnapprovedTaskError as exc:
                            raise BrokerError(exc.code, str(exc)) from exc
                        usage.register_active_call(eff_settings, call_id, est)
                        try:
                            usage.begin_pending_call(
                                eff_settings,
                                call_id=call_id,
                                estimated_max_cost_usd=est,
                                session_id=session_id,
                                now=self.clock(),
                            )
                        except usage.UsageIntegrityError as exc:
                            usage.unregister_active_call(eff_settings, call_id)
                            if exc.code in ("usage_corrupt", "unreconciled_call"):
                                pre_suspend_info = (
                                    exc.code,
                                    exc.detail,
                                    "budget",
                                    self._mark_suspended_unlocked(st),
                                )
                            else:
                                raise BrokerError(exc.code, exc.detail) from exc
                        else:
                            call_gen = st.lifecycle_gen
                            st.in_flight[call_id] = _cancel_cb

            if pre_suspend_info is None and pre_task_cap_err is None:
                dispatched = False
                try:
                    masked = redact_messages(messages)
                    specs = [
                        ToolSpec(
                            name=str(t.get("name") or ""),
                            description=str(t.get("description") or ""),
                            parameters=dict(t.get("parameters") or {}),
                        )
                        if isinstance(t, dict)
                        else t
                        for t in tools
                    ]
                    max_out = int(getattr(eff_settings.employee, "max_output_tokens", 1024) or 1024)
                    client, closer = ctx.provider_client_factory(model_name, max_out, cancel_ev)
                    if closer is not None:
                        client_close_holder.append(closer)
                    # Built-in adapters recheck the signed text on every payload they build, retries too; it
                    # is passed with this call only, so a reused adapter never carries it into another call.
                    chat_kwargs: dict[str, Any] = {"max_tokens": max_out}
                    if employee_static is not None and getattr(client, "checks_system_prompt", False):
                        chat_kwargs["required_system_prompt"] = employee_static
                    if employee_static is not None and (
                        redact_messages([{"role": "system", "content": employee_static}])[0]["content"]
                        != employee_static
                    ):
                        # A secret registered since the check (e.g. by the provider client) would make the
                        # adapter send different system text than the broker verified.
                        wire_refusal = BrokerError(
                            "invalid_signature", "The signed role pack holds text the secret filter would mask"
                        )
                    elif not cancel_ev.is_set():
                        dispatched = True
                        try:
                            reply = client.chat(masked, specs, **chat_kwargs)
                        except SystemPromptChanged as changed:
                            # The adapter's own check, on the payload it was about to send (retries too).
                            wire_refusal = BrokerError(
                                "invalid_signature", "The signed role pack holds text the secret filter would mask"
                            )
                            if changed.sent_before:
                                call_exc = changed  # a request went out: account for it as a failed call
                            else:
                                dispatched = False
                        except BaseException as exc:  # noqa: BLE001
                            call_exc = exc
                finally:
                    try:
                        with st.state_lock:
                            st.in_flight.pop(call_id, None)
                            st.drain_cond.notify_all()
                            if not dispatched and wire_refusal is not None:
                                # Nothing was sent: give the step back before the next call can see the cap.
                                try:
                                    self.task_starts.refund_step(task_id)
                                except Exception:  # noqa: BLE001
                                    pass

                            if st.offboarding_sealed:
                                # §6.3.4: never write or recreate usage/ after seal
                                pass
                            elif not dispatched:
                                try:
                                    usage.reconcile_pending_call(
                                        eff_settings,
                                        call_id=call_id,
                                        book_conservative=False,
                                        owner_reason="aborted_before_dispatch",
                                    )
                                except usage.UsageIntegrityError as exc:
                                    post_suspend_info = (
                                        f"Failed reconciling aborted model call ({exc.code}): {exc.detail}",
                                        "usage-write-failed",
                                        self._mark_suspended_unlocked(st),
                                    )
                            elif reply is not None and getattr(reply, "usage", None) is not None and call_exc is None:
                                counts = reply.usage
                                row = {
                                    "ts": float(self.clock()),
                                    "source": source,
                                    "session_id": session_id,
                                    "call_id": call_id,
                                    "model": model_name,
                                    "local": False,
                                    "input": counts.input_tokens,
                                    "cached": counts.cached_input_tokens,
                                    "output": counts.output_tokens,
                                    "reasoning": getattr(counts, "reasoning_tokens", 0) or 0,
                                    "cache_write": getattr(counts, "cache_write_tokens", 0) or 0,
                                }
                                try:
                                    usage.commit_employee_usage(eff_settings, row, call_id=call_id)
                                    new_month = usage.employee_month_spend(eff_settings, now=self.clock())
                                    new_task = usage.employee_task_spend(
                                        eff_settings, session_id=session_id, since=task.started_at
                                    )
                                    if new_task >= task.max_spend_usd:
                                        post_task_revoke = True
                                        try:
                                            self.task_starts.set_status(
                                                task_id, "stopped", finished_at=self.clock()
                                            )
                                            task_cap_cancel_handles.extend(
                                                self._cancel_task_reads_unlocked(st, task_id)
                                            )
                                        except Exception as exc:  # noqa: BLE001
                                            post_suspend_info = (
                                                f"Failed stopping capped task {task_id}: {mask_everything(str(exc))}",
                                                "budget",
                                                self._mark_suspended_unlocked(st),
                                            )
                                    if (
                                        post_suspend_info is None
                                        and st.admission_state == "active"
                                        and new_month >= budget_cap
                                    ):
                                        post_suspend_info = (
                                            f"Month spend ${new_month:.4f} reached budget ${budget_cap}",
                                            "budget",
                                            self._mark_suspended_unlocked(st),
                                        )
                                except usage.UsageIntegrityError as exc:
                                    try:
                                        usage.reconcile_pending_call(
                                            eff_settings, call_id=call_id, book_conservative=True
                                        )
                                    except usage.UsageIntegrityError:
                                        pass
                                    post_suspend_info = (
                                        f"Failed recording model usage ({exc.code}): {exc.detail}",
                                        "usage-write-failed",
                                        self._mark_suspended_unlocked(st),
                                    )
                            else:
                                missing_u = (
                                    reply is not None and getattr(reply, "usage", None) is None and call_exc is None
                                )
                                try:
                                    usage.reconcile_pending_call(eff_settings, call_id=call_id, book_conservative=True)
                                    new_month = usage.employee_month_spend(eff_settings, now=self.clock())
                                    new_task = usage.employee_task_spend(
                                        eff_settings, session_id=session_id, since=task.started_at
                                    )
                                    if new_task >= task.max_spend_usd:
                                        post_task_revoke = True
                                        try:
                                            self.task_starts.set_status(
                                                task_id, "stopped", finished_at=self.clock()
                                            )
                                            task_cap_cancel_handles.extend(
                                                self._cancel_task_reads_unlocked(st, task_id)
                                            )
                                        except Exception as exc:  # noqa: BLE001
                                            post_suspend_info = (
                                                f"Failed stopping capped task {task_id}: {mask_everything(str(exc))}",
                                                "budget",
                                                self._mark_suspended_unlocked(st),
                                            )
                                    if missing_u:
                                        post_suspend_info = (
                                            "Model response omitted usage counts; failing closed",
                                            "budget-missing-usage",
                                            self._mark_suspended_unlocked(st),
                                        )
                                    elif (
                                        post_suspend_info is None
                                        and st.admission_state == "active"
                                        and new_month >= budget_cap
                                    ):
                                        post_suspend_info = (
                                            f"Month spend ${new_month:.4f} reached budget ${budget_cap}",
                                            "budget",
                                            self._mark_suspended_unlocked(st),
                                        )
                                except usage.UsageIntegrityError as exc:
                                    post_suspend_info = (
                                        f"Failed reconciling model usage ({exc.code}): {exc.detail}",
                                        "usage-write-failed",
                                        self._mark_suspended_unlocked(st),
                                    )
                    finally:
                        usage.unregister_active_call(eff_settings, call_id)

                with st.state_lock:
                    if (
                        not cancel_ev.is_set()
                        and not st.offboarding_sealed
                        and call_exc is None
                        and reply is not None
                        and getattr(reply, "usage", None) is None
                    ):
                        post_missing_usage = True
                    elif (
                        st.offboarding_sealed
                        or cancel_ev.is_set()
                        or st.lifecycle_gen != call_gen
                        or st.admission_state != "active"
                    ):
                        post_invalidated = True
                    elif call_exc is None and wire_refusal is None:
                        assert reply is not None and reply.usage is not None
                        out_canary_hit = _contains_canary(
                            [reply.text, [(tc.name, tc.id, tc.arguments) for tc in (reply.tool_calls or [])]],
                            ctx.canary_values,
                            ctx.canary_paths,
                        )
                        if out_canary_hit:
                            canary_handles = self._mark_suspended_unlocked(st)

        # Outside call_serial_lock: run suspension persistence & lease revocation network I/O
        if pre_suspend_info is not None:
            err_code, susp_reason, susp_trigger, handles = pre_suspend_info
            self._finalize_suspension(ctx, st, handles=handles, reason=susp_reason, trigger=susp_trigger)
            raise BrokerError(err_code, susp_reason)
        if pre_task_cap_err is not None:
            self._invoke_cancel_handles(task_cap_cancel_handles)
            self._sweep_cached_read_leases(ctx, rev_client=rev_client, task_id=task_id)
            raise BrokerError("budget_exceeded", pre_task_cap_err)

        if wire_refusal is not None or post_invalidated:
            _release_client()  # the call ends without a reply: the provider client is no longer needed

        if post_suspend_info is not None:
            p_reason, p_trigger, handles = post_suspend_info
            self._finalize_suspension(ctx, st, handles=handles, reason=p_reason, trigger=p_trigger)
        elif out_canary_hit:
            self._finalize_suspension(
                ctx,
                st,
                handles=canary_handles,
                reason="Canary detected in model output",
                trigger="canary",
            )
            raise BrokerError("suspended", "Canary detected in model output")
        elif post_task_revoke:
            self._invoke_cancel_handles(task_cap_cancel_handles)
            self._sweep_cached_read_leases(ctx, rev_client=rev_client, task_id=task_id)

        if post_missing_usage:
            raise BrokerError("budget_exceeded", "Model response omitted usage counts; failing closed")
        if post_invalidated:
            raise BrokerError("suspended", "Model call invalidated by suspension or offboarding")
        if wire_refusal is not None:
            raise wire_refusal
        if call_exc is not None:
            raise BrokerError("internal_error", f"Model provider error: {mask_everything(str(call_exc))}") from call_exc
        assert reply is not None and reply.usage is not None
        return BrokerModelReply(
            text=str(reply.text or ""),
            tool_calls=tuple(
                {"id": tc.id, "name": tc.name, "arguments": dict(tc.arguments)}
                for tc in (reply.tool_calls or [])
            ),
            usage={
                "input_tokens": reply.usage.input_tokens,
                "cached_input_tokens": reply.usage.cached_input_tokens,
                "output_tokens": reply.usage.output_tokens,
                "reasoning_tokens": getattr(reply.usage, "reasoning_tokens", 0),
                "cache_write_tokens": getattr(reply.usage, "cache_write_tokens", 0),
            },
        )

    # --- BrokerClient: GitHub installation leases & actions (§6.2) ------------------------------------------

    def _mint_installation_token(
        self,
        ctx: EmployeeBrokerContext,
        *,
        repo: str,
        permissions: dict[str, str],
        close_holder: list[Callable[[], None]] | None = None,
        cancel_ev: threading.Event | None = None,
    ) -> tuple[str, float]:
        if not ctx.github_app_id or not ctx.github_installation_id or not ctx.github_private_key_pem:
            raise BrokerError("broker_locked", "GitHub App credentials unavailable in broker")
        try:
            self.lease_store.kek_store.ensure_kek()
        except Exception as exc:  # noqa: BLE001
            raise BrokerError(
                "broker_locked", f"Broker lease KEK unavailable before mint: {mask_everything(str(exc))}"
            ) from exc
        repo_short = repo.split("/", 1)[-1]
        app_jwt = _mint_github_app_jwt(ctx.github_app_id, ctx.github_private_key_pem, now=int(self.clock()))
        url = f"{ctx.github_api_base.rstrip('/')}/app/installations/{ctx.github_installation_id}/access_tokens"
        status, data = _cancellable_http_json(
            "POST",
            url,
            headers={
                "Authorization": f"Bearer {app_jwt}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "atlas-broker",
            },
            payload={"repositories": [repo_short], "permissions": permissions},
            close_holder=close_holder,
            cancel_ev=cancel_ev,
        )
        if status >= 400:
            raise BrokerError("internal_error", f"Failed minting GitHub installation token: HTTP {status}")
        token = str((data or {}).get("token") or "")
        if not token:
            raise BrokerError("internal_error", "GitHub access_tokens response omitted token")
        default_exp = self.clock() + 3600.0
        expires_at = default_exp
        raw_exp = (data or {}).get("expires_at")
        if isinstance(raw_exp, str) and raw_exp.strip():
            try:
                parsed_ts = datetime.fromisoformat(raw_exp.strip().replace("Z", "+00:00")).timestamp()
                expires_at = min(parsed_ts, default_exp)
            except ValueError:
                expires_at = default_exp
        return token, expires_at

    def _github_api_call_with_headers(
        self,
        ctx: EmployeeBrokerContext,
        *,
        token: str,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        close_holder: list[Callable[[], None]] | None = None,
        cancel_ev: threading.Event | None = None,
    ) -> tuple[Any, dict[str, str]]:
        url = f"{ctx.github_api_base.rstrip('/')}{path}"
        status, data, resp_headers = _cancellable_http_json_with_headers(
            method,
            url,
            headers={
                "Authorization": f"token {token}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "atlas-broker",
            },
            payload=payload,
            close_holder=close_holder,
            cancel_ev=cancel_ev,
        )
        if status >= 400:
            raise BrokerError("internal_error", f"GitHub API HTTP {status}")
        return data, resp_headers

    def _github_branch_provenance(
        self,
        ctx: EmployeeBrokerContext,
        *,
        token: str,
        repo: str,
        branch: str,
        base_ref: str | None,
        close_holder: list[Callable[[], None]] | None = None,
        cancel_ev: threading.Event | None = None,
    ) -> dict[str, Any]:
        base_url = ctx.github_api_base.rstrip("/")
        hdrs = {
            "Authorization": f"token {token}",
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "User-Agent": "atlas-broker",
        }
        b_status, b_data, _ = _cancellable_http_json_with_headers(
            "GET",
            f"{base_url}/repos/{repo}/branches/{urllib.parse.quote(branch, safe='')}",
            headers=hdrs,
            close_holder=close_holder,
            cancel_ev=cancel_ev,
        )
        if b_status == 404:
            return {
                "exists": False,
                "head_sha": "",
                "commits": [],
                "truncated": False,
                "employee_actor_id": ctx.github_actor_id,
            }
        if b_status >= 400:
            raise BrokerError("internal_error", f"GitHub API HTTP {b_status}")
        commit_obj = b_data.get("commit") if isinstance(b_data, dict) else None
        head_sha = str(commit_obj.get("sha") or "") if isinstance(commit_obj, dict) else ""

        resolved_base = str(base_ref or "").strip()
        if not resolved_base:
            r_status, r_data, _ = _cancellable_http_json_with_headers(
                "GET",
                f"{base_url}/repos/{repo}",
                headers=hdrs,
                close_holder=close_holder,
                cancel_ev=cancel_ev,
            )
            if r_status != 200 or not isinstance(r_data, dict):
                return {
                    "exists": True,
                    "head_sha": head_sha,
                    "commits": [],
                    "truncated": True,
                    "employee_actor_id": ctx.github_actor_id,
                }
            resolved_base = str(r_data.get("default_branch") or "").strip()
            if not resolved_base or not _is_safe_branch_name(resolved_base):
                return {
                    "exists": True,
                    "head_sha": head_sha,
                    "commits": [],
                    "truncated": True,
                    "employee_actor_id": ctx.github_actor_id,
                }

        cmp_path = (
            f"/repos/{repo}/compare/"
            f"{urllib.parse.quote(resolved_base, safe='')}...{urllib.parse.quote(branch, safe='')}"
        )
        c_status, c_data, _ = _cancellable_http_json_with_headers(
            "GET",
            f"{base_url}{cmp_path}",
            headers=hdrs,
            close_holder=close_holder,
            cancel_ev=cancel_ev,
        )
        if c_status != 200 or not isinstance(c_data, dict):
            return {
                "exists": True,
                "head_sha": head_sha,
                "commits": [],
                "truncated": True,
                "employee_actor_id": ctx.github_actor_id,
            }
        raw_commits = c_data.get("commits")
        total_commits = c_data.get("total_commits")
        ahead_by = c_data.get("ahead_by")
        truncated = (
            (not isinstance(raw_commits, list))
            or (type(total_commits) is int and total_commits > len(raw_commits))
            or (type(ahead_by) is int and ahead_by > len(raw_commits))
        )
        norm_commits: list[dict[str, Any]] = []
        if isinstance(raw_commits, list):
            for c in raw_commits:
                if not isinstance(c, dict):
                    truncated = True
                    continue
                c_author = c.get("author")
                c_committer = c.get("committer")
                norm_commits.append(
                    {
                        "sha": str(c.get("sha") or ""),
                        "author_id": c_author.get("id") if isinstance(c_author, dict) else None,
                        "committer_id": c_committer.get("id") if isinstance(c_committer, dict) else None,
                    }
                )
        return {
            "exists": True,
            "head_sha": head_sha,
            "commits": norm_commits,
            "truncated": truncated,
            "employee_actor_id": ctx.github_actor_id,
        }

    def _github_api_call(
        self,
        ctx: EmployeeBrokerContext,
        *,
        token: str,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        close_holder: list[Callable[[], None]] | None = None,
        cancel_ev: threading.Event | None = None,
    ) -> dict[str, Any]:
        data, resp_headers = self._github_api_call_with_headers(
            ctx,
            token=token,
            method=method,
            path=path,
            payload=payload,
            close_holder=close_holder,
            cancel_ev=cancel_ev,
        )
        has_next = _has_next_link(resp_headers.get("link"), ctx.github_api_base)
        if isinstance(data, dict):
            return data
        return {"items": data, "has_next_page": has_next}

    def _check_connector_budget_and_pending_unlocked(
        self,
        eff: EffectiveDecisionState,
        eff_settings: Settings,
        budget_cap: Decimal,
        st: _EmployeeSyncState,
        *,
        task: TaskStartRecord,
        session_id: str,
    ) -> tuple[str, str, str, list[Callable[[], None]]] | None:
        if eff.budget_widening_required:
            raise BrokerError(
                "budget_exceeded",
                "Post-budget suspension resume requires a widening raising monthly_budget_usd or a new month",
            )
        try:
            u_state = usage.read_usage_state_checked(eff_settings)
            for cid in ((u_state or {}).get("pending_calls") or {}):
                if usage.active_call_cost(eff_settings, cid) is None:
                    return (
                        "unreconciled_call",
                        f"Unresolved pending_call {cid} blocks connector action",
                        "budget",
                        self._mark_suspended_unlocked(st),
                    )
            month_spend = usage.employee_month_spend(eff_settings, now=self.clock())
            task_spend = usage.employee_task_spend(eff_settings, session_id=session_id, since=task.started_at)
        except usage.UsageIntegrityError as exc:
            return (exc.code, exc.detail, "budget", self._mark_suspended_unlocked(st))
        if budget_cap <= Decimal("0") or month_spend >= budget_cap:
            return (
                "budget_exceeded",
                f"Month spend ${month_spend:.4f} reached budget ${budget_cap}",
                "budget",
                self._mark_suspended_unlocked(st),
            )
        if task_spend >= task.max_spend_usd:
            try:
                self.task_starts.set_status(task.task_id, "stopped", finished_at=self.clock())
            except Exception as exc:  # noqa: BLE001
                return (
                    "internal_error",
                    f"Failed stopping capped task {task.task_id}: {mask_everything(str(exc))}",
                    "budget",
                    self._mark_suspended_unlocked(st),
                )
            return (
                "unapproved_task",
                f"Task {task.task_id} spend ${task_spend:.4f} reached cap ${task.max_spend_usd}",
                "__task_cap__",
                self._cancel_task_reads_unlocked(st, task.task_id),
            )
        return None

    def _record_minted_lease_or_revoke(
        self,
        *,
        rev_client: RevocationHttpClient,
        token: str,
        lease_id: str,
        ctx: EmployeeBrokerContext,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        connector: str,
        repos: list[str],
        permissions: dict[str, str],
        issued_at: float,
        expires_at: float,
        cache_read_only: bool,
    ) -> tuple[bool, str | None]:
        try:
            rec = self.lease_store.record_minted_lease(
                lease_id=lease_id,
                employee=ctx.employee,
                employee_id=ctx.employee_id,
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=lifecycle_gen,
                connector=connector,
                repos=repos,
                permissions=permissions,
                token=token,
                issued_at=issued_at,
                expires_at=expires_at,
                cache_read_only=cache_read_only,
            )
            if isinstance(rec, tuple):
                return rec
            return bool(cache_read_only), None
        except Exception as exc:  # noqa: BLE001
            verified_401 = False
            try:
                rev_client.revoke_installation_token(token)
                verified_401 = rev_client.verify_revoked_401(token) == 401
            except Exception:  # noqa: BLE001
                pass
            cleaned_exc = mask_everything(str(exc))
            if not verified_401:
                st = self._get_state(ctx.employee_id)
                with st.state_lock:
                    handles = self._mark_suspended_unlocked(st)
                susp_detail = ""
                try:
                    self._finalize_suspension(
                        ctx,
                        st,
                        handles=handles,
                        reason=f"Unrecorded minted lease {lease_id} failed emergency 401 revocation",
                        trigger="lease-recovery",
                    )
                except Exception as fin_exc:  # noqa: BLE001
                    susp_detail = f"; fail-closed suspend error: {mask_everything(str(fin_exc))}"
                raise BrokerError(
                    "internal_error",
                    f"Failed recording minted lease {lease_id} (emergency_revoked_401=False): {cleaned_exc}{susp_detail}",
                ) from exc
            raise BrokerError(
                "internal_error",
                f"Failed recording minted lease {lease_id} (emergency_revoked_401=True): {cleaned_exc}",
            ) from exc

    def connector_call(
        self,
        *,
        task_id: str,
        session_id: str,
        lifecycle_gen: int,
        connector: str,
        action: str,
        repo: str,
        payload: dict[str, Any],
    ) -> BrokerConnectorReply:
        if connector != "github" or action not in _ALLOWED_GITHUB_ACTIONS:
            raise BrokerError("scope_denied", f"Unsupported connector/action: {connector}:{action}")
        _validate_repo_slug(repo)
        if action == "git_push":
            raw_base_sha = payload.get("base_sha")
            return self.push_bundle(
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=lifecycle_gen,
                repo=repo,
                branch=str(payload.get("branch") or ""),
                bundle_path=Path(str(payload.get("bundle_path") or "")),
                bundle_sha256=str(payload.get("bundle_sha256") or ""),
                base_sha=str(raw_base_sha) if isinstance(raw_base_sha, str) and raw_base_sha else None,
            )

        task, ctx, st = self._resolve_task_context(task_id)
        if _contains_canary(payload, ctx.canary_values, ctx.canary_paths):
            self.suspend_employee(ctx.employee_id, reason="Canary string detected in connector payload", trigger="canary")
            raise BrokerError("suspended", "Canary string detected in connector payload")

        is_write = action in ("github_comment", "github_pr", "github_request_review", "github_pr_reply")
        call_id = f"conn-{uuid.uuid4().hex[:12]}"
        cancel_ev = threading.Event()
        client_close_holder: list[Callable[[], None]] = []

        def _cancel_conn() -> None:
            cancel_ev.set()
            for fn in list(client_close_holder):
                try:
                    fn()
                except Exception:  # noqa: BLE001
                    pass

        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        conn_susp_info: tuple[str, str, str, list[Callable[[], None]]] | None = None
        read_write_epoch = 0
        write_busy = False
        write_cancel_reads: list[Callable[[], None]] = []
        with st.state_lock:
            eff, eff_settings, budget_cap = self._verify_active_decisions_and_suspension(ctx, st)
            self._enforce_broker_hire_checks(ctx, eff_settings, eff, surface="outbound", target=repo)
            targets = [str(t).strip().lower() for t in (eff.latest_hire or {}).get("payload", {}).get("targets", []) if str(t).strip()]
            if repo.strip().lower() not in targets:
                raise BrokerError("scope_denied", f"Repository {repo!r} is not in signed hire targets")
            listed_people = frozenset(
                int(x) for x in ((eff.latest_hire or {}).get("payload", {}).get("listed_people") or []) if type(x) is int
            )
            if lifecycle_gen != st.lifecycle_gen:
                raise BrokerError(
                    "unapproved_task",
                    f"Task {task_id} lifecycle_gen={lifecycle_gen} does not match current generation {st.lifecycle_gen}",
                )
            try:
                approved_task = self.task_starts.validate_active_task(
                    task_id=task_id,
                    session_id=session_id,
                    employee_id=ctx.employee_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    action=action,
                    now=self.clock(),
                )
            except UnapprovedTaskError as exc:
                raise BrokerError(exc.code, str(exc)) from exc
            conn_susp_info = self._check_connector_budget_and_pending_unlocked(
                eff, eff_settings, budget_cap, st, task=approved_task, session_id=session_id
            )
            if conn_susp_info is None:
                call_gen = st.lifecycle_gen
                st.in_flight[call_id] = _cancel_conn
                if is_write:
                    st.active_writes[task_id] = st.active_writes.get(task_id, 0) + 1
                    st.task_write_epoch[task_id] = st.task_write_epoch.get(task_id, 0) + 1
                    write_cancel_reads = list(st.task_in_flight_reads.pop(task_id, {}).values())
                else:
                    st.task_in_flight_reads.setdefault(task_id, {})[call_id] = _cancel_conn
                    read_write_epoch = st.task_write_epoch.get(task_id, 0)
                    write_busy = st.active_writes.get(task_id, 0) > 0

        for cancel_read in write_cancel_reads:
            try:
                cancel_read()
            except Exception:  # noqa: BLE001
                pass

        if conn_susp_info is not None:
            err_code, susp_reason, susp_trigger, handles = conn_susp_info
            if susp_trigger == "__task_cap__":
                self._invoke_cancel_handles(handles)
                self._sweep_cached_read_leases(ctx, rev_client=rev_client, task_id=task_id)
                raise BrokerError(err_code, susp_reason)
            self._finalize_suspension(ctx, st, handles=handles, reason=susp_reason, trigger=susp_trigger)
            raise BrokerError(err_code, susp_reason)

        perms = _github_permissions_for_action(action)
        lease_id = ""
        verified_401 = False
        conn_body_err: BaseException | None = None
        try:
            # Read-only caching inside owner broker vs write invalidation (§6.2)
            if action == "github_read":
                pr_num = payload.get("pr_number")
                issue_num = payload.get("issue_number")
                pulls_head = payload.get("pulls_head")
                prov_branch_raw = payload.get("branch_provenance")
                wants_comments = bool(payload.get("comments"))
                wants_events = bool(payload.get("events"))
                wants_pr_comment_edits = bool(payload.get("pr_comment_edits"))
                wants_issue_edits = bool(payload.get("issue_edits"))
                wants_branch_provenance = prov_branch_raw is not None
                http_method = "GET"
                api_path = f"/repos/{repo}/issues"
                api_payload: dict[str, Any] | None = None
                prov_branch = ""
                prov_base_ref: str | None = None
                enforce_pr_comment_gql_owner = False
                enforce_pr_comment_rest_owner = False
                strip_gql_errors_data = False
                pr_comment_pr_num: int | None = None
                pr_owner_actor_id: int | None = None
                if wants_branch_provenance:
                    prov_branch = str(prov_branch_raw or "").strip()
                    if not prov_branch.startswith(f"atlas/{ctx.employee}/") or not _is_safe_branch_name(prov_branch):
                        raise BrokerError("scope_denied", "branch_provenance must target an employee branch")
                    raw_base_ref = str(payload.get("base_ref") or "").strip()
                    if raw_base_ref:
                        if not _is_safe_branch_name(raw_base_ref):
                            raise BrokerError("bad_request", "Invalid base_ref for branch provenance check")
                        prov_base_ref = raw_base_ref
                elif pr_num is not None and wants_pr_comment_edits:
                    pr_num_i = _parse_positive_int(pr_num, "pr_number")
                    if ctx.github_actor_id is None:
                        raise BrokerError("scope_denied", "PR comment reads require owner-configured github_actor_id")
                    pr_owner_actor_id = _parse_positive_int(ctx.github_actor_id, "github_actor_id")
                    enforce_pr_comment_gql_owner = True
                    raw_after = payload.get("after")
                    after_cur: str | None = None
                    if raw_after is not None:
                        if (
                            not isinstance(raw_after, str)
                            or not raw_after.strip()
                            or len(raw_after) > 256
                            or any(ord(c) < 32 for c in raw_after)
                        ):
                            raise BrokerError("bad_request", "Invalid GraphQL pagination cursor")
                        after_cur = raw_after.strip()
                    owner_part, repo_part = repo.split("/", 1)
                    http_method = "POST"
                    api_path = "/graphql"
                    api_payload = {
                        "query": _PR_COMMENT_EDITS_GRAPHQL,
                        "variables": {
                            "owner": owner_part,
                            "name": repo_part,
                            "number": pr_num_i,
                            "after": after_cur,
                        },
                    }
                elif issue_num is not None and wants_issue_edits:
                    issue_num_i = _parse_positive_int(issue_num, "issue_number")
                    strip_gql_errors_data = True
                    raw_after = payload.get("after")
                    after_cur = None
                    if raw_after is not None:
                        if (
                            not isinstance(raw_after, str)
                            or not raw_after.strip()
                            or len(raw_after) > 256
                            or any(ord(c) < 32 for c in raw_after)
                        ):
                            raise BrokerError("bad_request", "Invalid GraphQL pagination cursor")
                        after_cur = raw_after.strip()
                    owner_part, repo_part = repo.split("/", 1)
                    http_method = "POST"
                    api_path = "/graphql"
                    api_payload = {
                        "query": _ISSUE_READ_EDITS_GRAPHQL,
                        "variables": {
                            "owner": owner_part,
                            "name": repo_part,
                            "number": issue_num_i,
                            "after": after_cur,
                        },
                    }
                else:
                    if pr_num is not None:
                        pr_num_i = _parse_positive_int(pr_num, "pr_number")
                        if wants_comments:
                            if ctx.github_actor_id is None:
                                raise BrokerError(
                                    "scope_denied", "PR comment reads require owner-configured github_actor_id"
                                )
                            pr_owner_actor_id = _parse_positive_int(ctx.github_actor_id, "github_actor_id")
                            enforce_pr_comment_rest_owner = True
                            pr_comment_pr_num = pr_num_i
                        api_path = (
                            f"/repos/{repo}/issues/{pr_num_i}/comments" if wants_comments else f"/repos/{repo}/pulls/{pr_num_i}"
                        )
                    elif pulls_head is not None:
                        head_ref = str(pulls_head or "").strip()
                        if not _is_safe_branch_name(head_ref):
                            raise BrokerError("bad_request", "Invalid pulls_head branch name")
                        owner_prefix = repo.split("/", 1)[0]
                        head_param = head_ref if ":" in head_ref else f"{owner_prefix}:{head_ref}"
                        encoded_head = urllib.parse.quote(head_param, safe=":")
                        api_path = f"/repos/{repo}/pulls?state=all&head={encoded_head}"
                    elif issue_num is not None:
                        issue_num_i = _parse_positive_int(issue_num, "issue_number")
                        if wants_comments:
                            api_path = f"/repos/{repo}/issues/{issue_num_i}/comments"
                        elif wants_events:
                            api_path = f"/repos/{repo}/issues/{issue_num_i}/events"
                        else:
                            api_path = f"/repos/{repo}/issues/{issue_num_i}"
                    else:
                        api_path = f"/repos/{repo}/issues"

                    page_params: list[str] = []
                    if payload.get("page") is not None:
                        page_i = _parse_positive_int(payload.get("page"), "page")
                        page_params.append(f"page={page_i}")
                    if payload.get("per_page") is not None:
                        per_page_i = _parse_positive_int(payload.get("per_page"), "per_page")
                        if per_page_i > 100:
                            raise BrokerError("bad_request", "per_page must be <= 100")
                        page_params.append(f"per_page={per_page_i}")
                    if page_params:
                        sep = "&" if "?" in api_path else "?"
                        api_path = f"{api_path}{sep}{'&'.join(page_params)}"

                self._sweep_cached_read_leases(
                    ctx, rev_client=rev_client, task_id=task_id, expired_only=True
                )
                cached = (
                    None
                    if write_busy
                    else self.lease_store.get_cached_read_lease(
                        employee_id=ctx.employee_id,
                        task_id=task_id,
                        session_id=session_id,
                        lifecycle_gen=call_gen,
                        repo=repo,
                        permissions=perms,
                        now=self.clock(),
                    )
                )
                ephemeral_read_lease = False
                displaced_expired_lid: str | None = None
                if cached is not None:
                    lease_id, token = cached
                else:
                    lease_id = f"lease_{uuid.uuid4().hex[:12]}"
                    token, exp = self._mint_installation_token(
                        ctx, repo=repo, permissions=perms, close_holder=client_close_holder, cancel_ev=cancel_ev
                    )
                    cached_in_cache, displaced_expired_lid = self._record_minted_lease_or_revoke(
                        rev_client=rev_client,
                        token=token,
                        lease_id=lease_id,
                        ctx=ctx,
                        task_id=task_id,
                        session_id=session_id,
                        lifecycle_gen=call_gen,
                        connector=connector,
                        repos=[repo],
                        permissions=perms,
                        issued_at=self.clock(),
                        expires_at=exp,
                        cache_read_only=not write_busy,
                    )
                    ephemeral_read_lease = not cached_in_cache
                    if displaced_expired_lid is not None:
                        try:
                            self.lease_store.revoke_lease_verified_401(
                                displaced_expired_lid, revocation_client=rev_client
                            )
                        except Exception as exc:  # noqa: BLE001
                            raise BrokerError(
                                "internal_error",
                                f"Failed revoking displaced read lease: {mask_everything(str(exc))}",
                            ) from exc

                def _revoke_read_lease_on_abort() -> Exception | None:
                    targets_lids = set(
                        self.lease_store.cached_read_lease_ids(employee_id=ctx.employee_id, task_id=task_id)
                    )
                    if lease_id:
                        targets_lids.add(lease_id)
                    try:
                        unrevoked = set(self.lease_store.unrevoked_lease_ids(employee_id=ctx.employee_id))
                    except Exception as exc:  # noqa: BLE001
                        return exc
                    first_err: Exception | None = None
                    for r_lid in sorted(targets_lids):
                        if r_lid not in unrevoked:
                            continue
                        try:
                            self.lease_store.revoke_lease_verified_401(r_lid, revocation_client=rev_client)
                        except Exception as exc:  # noqa: BLE001
                            if first_err is None:
                                first_err = exc
                    return first_err

                read_done_err: BaseException | None = None
                resp_data: Any = None
                aborted_or_inv = False
                epoch_changed = False
                read_verified_401 = False
                try:
                    with st.state_lock:
                        pre_inv = (
                            cancel_ev.is_set()
                            or st.offboarding_sealed
                            or st.lifecycle_gen != call_gen
                            or st.admission_state != "active"
                        )
                    if pre_inv:
                        raise BrokerError("suspended", "Connector call invalidated by suspension or offboarding")

                    if wants_branch_provenance:
                        resp_data = self._github_branch_provenance(
                            ctx,
                            token=token,
                            repo=repo,
                            branch=prov_branch,
                            base_ref=prov_base_ref,
                            close_holder=client_close_holder,
                            cancel_ev=cancel_ev,
                        )
                    else:
                        if enforce_pr_comment_rest_owner and pr_comment_pr_num is not None and pr_owner_actor_id is not None:
                            pr_meta = self._github_api_call(
                                ctx,
                                token=token,
                                method="GET",
                                path=f"/repos/{repo}/pulls/{pr_comment_pr_num}",
                                close_holder=client_close_holder,
                                cancel_ev=cancel_ev,
                            )
                            _assert_own_open_draft_pr(
                                pr_meta,
                                expected_actor_id=pr_owner_actor_id,
                                employee_slug=ctx.employee,
                                graphql=False,
                                message="PR comment reads restricted to own open draft PR on employee branch",
                            )
                        resp_data = self._github_api_call(
                            ctx,
                            token=token,
                            method=http_method,
                            path=api_path,
                            payload=api_payload,
                            close_holder=client_close_holder,
                            cancel_ev=cancel_ev,
                        )
                        if enforce_pr_comment_gql_owner and pr_owner_actor_id is not None:
                            if not isinstance(resp_data, dict):
                                raise BrokerError("internal_error", "Malformed GraphQL response for PR comment read")
                            gql_data = resp_data.get("data")
                            gql_repo = gql_data.get("repository") if isinstance(gql_data, dict) else None
                            gql_pr_node = gql_repo.get("pullRequest") if isinstance(gql_repo, dict) else None
                            if resp_data.get("errors"):
                                if isinstance(gql_pr_node, dict):
                                    _assert_own_open_draft_pr(
                                        gql_pr_node,
                                        expected_actor_id=pr_owner_actor_id,
                                        employee_slug=ctx.employee,
                                        graphql=True,
                                        message="PR comment reads restricted to own open draft PR on employee branch",
                                    )
                                resp_data = {"errors": resp_data["errors"]}
                            else:
                                _assert_own_open_draft_pr(
                                    gql_pr_node,
                                    expected_actor_id=pr_owner_actor_id,
                                    employee_slug=ctx.employee,
                                    graphql=True,
                                    message="PR comment reads restricted to own open draft PR on employee branch",
                                )
                        elif strip_gql_errors_data:
                            if not isinstance(resp_data, dict):
                                raise BrokerError("internal_error", "Malformed GraphQL response for issue read")
                            if resp_data.get("errors"):
                                resp_data = {"errors": resp_data["errors"]}
                    with st.state_lock:
                        post_inv = (
                            cancel_ev.is_set()
                            or st.offboarding_sealed
                            or st.lifecycle_gen != call_gen
                            or st.admission_state != "active"
                        )
                    if post_inv:
                        raise BrokerError("suspended", "Connector call invalidated by suspension or offboarding")
                except BaseException as exc:
                    read_done_err = exc
                finally:
                    with st.state_lock:
                        aborted_or_inv = (
                            cancel_ev.is_set()
                            or st.offboarding_sealed
                            or st.lifecycle_gen != call_gen
                            or st.admission_state != "active"
                        )
                        epoch_changed = st.task_write_epoch.get(task_id, 0) != read_write_epoch
                        write_overlapped = epoch_changed or (st.active_writes.get(task_id, 0) > 0)
                    if aborted_or_inv or write_overlapped:
                        if rev_err := _revoke_read_lease_on_abort():
                            raise BrokerError(
                                "internal_error",
                                f"Failed revoking aborted read lease: {mask_everything(str(rev_err))}",
                            ) from rev_err
                        if lease_id:
                            read_verified_401 = True
                    elif ephemeral_read_lease and lease_id:
                        try:
                            unrevoked = set(self.lease_store.unrevoked_lease_ids(employee_id=ctx.employee_id))
                            if lease_id in unrevoked:
                                read_verified_401 = self.lease_store.revoke_lease_verified_401(
                                    lease_id, revocation_client=rev_client
                                )
                            else:
                                read_verified_401 = True
                        except Exception as exc:  # noqa: BLE001
                            raise BrokerError(
                                "internal_error",
                                f"Failed revoking ephemeral read lease: {mask_everything(str(exc))}",
                            ) from exc
                if read_done_err is not None:
                    raise read_done_err
                if aborted_or_inv or epoch_changed:
                    raise BrokerError(
                        "suspended", "Connector call invalidated by suspension, write overlap, or task end"
                    )
                with st.state_lock:
                    if (
                        cancel_ev.is_set()
                        or st.offboarding_sealed
                        or st.lifecycle_gen != call_gen
                        or st.admission_state != "active"
                        or st.task_write_epoch.get(task_id, 0) != read_write_epoch
                    ):
                        raise BrokerError(
                            "suspended", "Connector call invalidated by suspension, write overlap, or task end"
                        )
                if _contains_canary(resp_data, ctx.canary_values, ctx.canary_paths):
                    with st.state_lock:
                        c_handles = self._mark_suspended_unlocked(st)
                    self._finalize_suspension(
                        ctx,
                        st,
                        handles=c_handles,
                        reason="Canary string detected in connector response",
                        trigger="canary",
                    )
                    raise BrokerError("suspended", "Canary string detected in connector response")
                return BrokerConnectorReply(
                    ok=True,
                    status="ok",
                    lease_id=lease_id,
                    verified_401=read_verified_401,
                    payload=resp_data if isinstance(resp_data, dict) else {"items": resp_data},
                )

            # Validate write-action inputs BEFORE revoking read leases or minting a write token
            write_issue_num = 0
            write_pr_num = 0
            write_employee_actor_id = 0
            write_reviewer_ids: list[int] = []
            write_reviewers: list[str] = []
            write_head_branch = ""
            write_base_branch = ""
            write_body = str(payload.get("body") or "")
            write_title = str(payload.get("title") or "")
            if mask_everything(write_body) != write_body or mask_everything(write_title) != write_title:
                raise BrokerError("scope_denied", "Potential secret detected in connector payload")
            if action == "github_comment":
                write_issue_num = _parse_positive_int(payload.get("issue_number"), "issue_number")
            elif action == "github_pr_reply":
                write_pr_num = _parse_positive_int(payload.get("pr_number"), "pr_number")
                if ctx.github_actor_id is None:
                    raise BrokerError(
                        "scope_denied",
                        "Owner broker requires configured EmployeeBrokerContext.github_actor_id for github_pr_reply",
                    )
                write_employee_actor_id = _parse_positive_int(ctx.github_actor_id, "github_actor_id")
                if payload.get("employee_actor_id") is not None:
                    req_actor_id = _parse_positive_int(payload.get("employee_actor_id"), "employee_actor_id")
                    if req_actor_id != write_employee_actor_id:
                        raise BrokerError(
                            "scope_denied",
                            "Payload employee_actor_id does not match owner-configured github_actor_id",
                        )
                if not write_body.strip():
                    raise BrokerError("bad_request", "PR reply body must be non-empty")
            elif action == "github_request_review":
                write_pr_num = _parse_positive_int(payload.get("pr_number"), "pr_number")
                if ctx.github_actor_id is None:
                    raise BrokerError(
                        "scope_denied",
                        "Owner broker requires configured EmployeeBrokerContext.github_actor_id for github_request_review",
                    )
                write_employee_actor_id = _parse_positive_int(ctx.github_actor_id, "github_actor_id")
                raw_rev_ids = payload.get("reviewer_ids")
                raw_rev_logins = payload.get("reviewers")
                if not isinstance(raw_rev_ids, (list, tuple)) or not raw_rev_ids:
                    raise BrokerError("scope_denied", "reviewer_ids must be a non-empty list of listed numeric IDs")
                for rid in raw_rev_ids:
                    if type(rid) is not int or rid <= 0 or rid not in listed_people:
                        raise BrokerError("scope_denied", f"Reviewer ID {rid!r} is not in signed hire listed_people")
                    write_reviewer_ids.append(rid)
                if not isinstance(raw_rev_logins, (list, tuple)) or not raw_rev_logins:
                    raise BrokerError("bad_request", "reviewers must be a non-empty list of logins")
                login_re = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62}[A-Za-z0-9])?$")
                for login_val in raw_rev_logins:
                    if not isinstance(login_val, str):
                        raise BrokerError("bad_request", "Invalid reviewer login in request")
                    clean_login = login_val.strip()
                    if not clean_login or not login_re.fullmatch(clean_login) or mask_everything(clean_login) != clean_login:
                        raise BrokerError("bad_request", "Invalid reviewer login in request")
                    write_reviewers.append(clean_login)
            else:  # github_pr (draft pull request only!)
                write_head_branch = str(payload.get("head") or "")
                if not write_head_branch.startswith(f"atlas/{ctx.employee}/") or not _is_safe_branch_name(
                    write_head_branch
                ):
                    raise BrokerError("scope_denied", "PR head branch must start with atlas/<employee>/")
                write_base_branch = str(payload.get("base") or "main")
                if not _is_safe_branch_name(write_base_branch):
                    raise BrokerError("scope_denied", "Invalid PR base branch name")
                if (
                    redact_secrets(write_head_branch) != write_head_branch
                    or redact_secrets(write_base_branch) != write_base_branch
                ):
                    raise BrokerError("scope_denied", "Potential secret detected in PR branch name")

            # Write action: immediately revoke any cached read leases for this task BEFORE mint/write
            self._sweep_cached_read_leases(ctx, rev_client=rev_client, task_id=task_id)

            lease_id = f"lease_{uuid.uuid4().hex[:12]}"
            token, exp = self._mint_installation_token(
                ctx, repo=repo, permissions=perms, close_holder=client_close_holder, cancel_ev=cancel_ev
            )
            self._record_minted_lease_or_revoke(
                rev_client=rev_client,
                token=token,
                lease_id=lease_id,
                ctx=ctx,
                task_id=task_id,
                session_id=session_id,
                lifecycle_gen=call_gen,
                connector=connector,
                repos=[repo],
                permissions=perms,
                issued_at=self.clock(),
                expires_at=exp,
                cache_read_only=False,
            )
            revoke_err: Exception | None = None
            resp_data: Any = None
            try:
                if cancel_ev.is_set():
                    raise BrokerError("suspended", "Connector call cancelled")
                if action == "github_comment":
                    resp_data = self._github_api_call(
                        ctx,
                        token=token,
                        method="POST",
                        path=f"/repos/{repo}/issues/{write_issue_num}/comments",
                        payload={"body": write_body},
                        close_holder=client_close_holder,
                        cancel_ev=cancel_ev,
                    )
                elif action == "github_pr_reply":
                    pr_meta = self._github_api_call(
                        ctx,
                        token=token,
                        method="GET",
                        path=f"/repos/{repo}/pulls/{write_pr_num}",
                        close_holder=client_close_holder,
                        cancel_ev=cancel_ev,
                    )
                    _assert_own_open_draft_pr(
                        pr_meta,
                        expected_actor_id=write_employee_actor_id,
                        employee_slug=ctx.employee,
                        graphql=False,
                        message="PR reply restricted to own open draft PR on employee branch",
                    )
                    resp_data = self._github_api_call(
                        ctx,
                        token=token,
                        method="POST",
                        path=f"/repos/{repo}/issues/{write_pr_num}/comments",
                        payload={"body": write_body},
                        close_holder=client_close_holder,
                        cancel_ev=cancel_ev,
                    )
                elif action == "github_request_review":
                    verified_by_id: dict[int, str] = {}
                    for rid in write_reviewer_ids:
                        user_by_id = self._github_api_call(
                            ctx,
                            token=token,
                            method="GET",
                            path=f"/user/{rid}",
                            close_holder=client_close_holder,
                            cancel_ev=cancel_ev,
                        )
                        resolved_login = (
                            str(user_by_id.get("login") or "").strip().lower()
                            if isinstance(user_by_id, dict)
                            else ""
                        )
                        if (
                            not isinstance(user_by_id, dict)
                            or user_by_id.get("id") != rid
                            or not resolved_login
                        ):
                            raise BrokerError("scope_denied", f"Unable to verify listed reviewer ID {rid}")
                        verified_by_id[rid] = resolved_login

                    requested_id_set = set(write_reviewer_ids)
                    for rev_login in write_reviewers:
                        user_by_login = self._github_api_call(
                            ctx,
                            token=token,
                            method="GET",
                            path=f"/users/{urllib.parse.quote(rev_login, safe='')}",
                            close_holder=client_close_holder,
                            cancel_ev=cancel_ev,
                        )
                        resolved_id = user_by_login.get("id") if isinstance(user_by_login, dict) else None
                        resolved_name = (
                            str(user_by_login.get("login") or "").strip().lower()
                            if isinstance(user_by_login, dict)
                            else ""
                        )
                        if (
                            not isinstance(user_by_login, dict)
                            or type(resolved_id) is not int
                            or resolved_id not in listed_people
                            or resolved_id not in requested_id_set
                            or resolved_name != rev_login.lower()
                            or verified_by_id.get(resolved_id) != rev_login.lower()
                        ):
                            raise BrokerError(
                                "scope_denied",
                                f"Reviewer login {rev_login!r} does not match a listed numeric reviewer_id",
                            )
                    pr_meta = self._github_api_call(
                        ctx,
                        token=token,
                        method="GET",
                        path=f"/repos/{repo}/pulls/{write_pr_num}",
                        close_holder=client_close_holder,
                        cancel_ev=cancel_ev,
                    )
                    pr_user_id = (pr_meta.get("user") or {}).get("id") if isinstance(pr_meta, dict) else None
                    pr_head_obj = pr_meta.get("head") if isinstance(pr_meta, dict) else None
                    pr_head_ref = (
                        pr_head_obj.get("ref")
                        if isinstance(pr_head_obj, dict)
                        else (pr_head_obj if isinstance(pr_head_obj, str) else "")
                    )
                    if (
                        not isinstance(pr_meta, dict)
                        or str(pr_meta.get("state") or "").upper() != "OPEN"
                        or pr_user_id != write_employee_actor_id
                        or not isinstance(pr_head_ref, str)
                        or not pr_head_ref.startswith(f"atlas/{ctx.employee}/")
                        or not _is_safe_branch_name(pr_head_ref)
                    ):
                        raise BrokerError(
                            "scope_denied",
                            "Review requests restricted to own open PR on employee branch",
                        )
                    if pr_meta.get("draft") is not False:
                        raise BrokerError(
                            "pr_draft_not_ready",
                            "Cannot request review while PR is still a draft; owner must mark PR ready for review first",
                        )
                    resp_data = self._github_api_call(
                        ctx,
                        token=token,
                        method="POST",
                        path=f"/repos/{repo}/pulls/{write_pr_num}/requested_reviewers",
                        payload={"reviewers": write_reviewers},
                        close_holder=client_close_holder,
                        cancel_ev=cancel_ev,
                    )
                else:  # github_pr (draft pull request only!)
                    resp_data = self._github_api_call(
                        ctx,
                        token=token,
                        method="POST",
                        path=f"/repos/{repo}/pulls",
                        payload={
                            "title": write_title,
                            "body": write_body,
                            "head": write_head_branch,
                            "base": write_base_branch,
                            "draft": True,
                        },
                        close_holder=client_close_holder,
                        cancel_ev=cancel_ev,
                    )
            finally:
                try:
                    verified_401 = self.lease_store.revoke_lease_verified_401(lease_id, revocation_client=rev_client)
                except Exception as exc:  # noqa: BLE001
                    revoke_err = exc
            if revoke_err is not None:
                raise BrokerError(
                    "internal_error", f"Failed revoking connector lease: {mask_everything(str(revoke_err))}"
                ) from revoke_err
            with st.state_lock:
                if cancel_ev.is_set() or st.offboarding_sealed or st.lifecycle_gen != call_gen or st.admission_state != "active":
                    raise BrokerError("suspended", "Connector call invalidated by suspension or offboarding")
            if _contains_canary(resp_data, ctx.canary_values, ctx.canary_paths):
                with st.state_lock:
                    c_handles = self._mark_suspended_unlocked(st)
                self._finalize_suspension(
                    ctx,
                    st,
                    handles=c_handles,
                    reason="Canary string detected in connector response",
                    trigger="canary",
                )
                raise BrokerError("suspended", "Canary string detected in connector response")
            return BrokerConnectorReply(
                ok=True,
                status="ok",
                lease_id=lease_id,
                url=str(resp_data.get("html_url") or ""),
                verified_401=verified_401,
                payload=resp_data,
            )
        except BaseException as exc:
            conn_body_err = exc
            raise
        finally:
            post_write_sweep_err: BaseException | None = None
            with st.state_lock:
                if is_write:
                    rem = st.active_writes.get(task_id, 0) - 1
                    if rem > 0:
                        st.active_writes[task_id] = rem
                    else:
                        st.active_writes.pop(task_id, None)
                    st.task_write_epoch[task_id] = st.task_write_epoch.get(task_id, 0) + 1
                else:
                    task_reads = st.task_in_flight_reads.get(task_id)
                    if task_reads is not None:
                        task_reads.pop(call_id, None)
                        if not task_reads:
                            st.task_in_flight_reads.pop(task_id, None)
                st.in_flight.pop(call_id, None)
                st.drain_cond.notify_all()
            if is_write:
                try:
                    self._sweep_cached_read_leases(ctx, rev_client=rev_client, task_id=task_id)
                except BaseException as exc:  # noqa: BLE001
                    post_write_sweep_err = exc
            if post_write_sweep_err is not None and conn_body_err is None:
                raise post_write_sweep_err

    def push_bundle(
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
    ) -> BrokerConnectorReply:
        """Ingest TOCTOU-safe git bundle into owner 0700 mirror and push via temporary pipe-fed ASKPASS token."""
        if not _SAFE_TASK_ID_RE.fullmatch(task_id):
            raise BrokerError("scope_denied", f"Unsafe task_id for push_bundle: {task_id!r}")
        task, ctx, st = self._resolve_task_context(task_id)
        if _contains_canary((branch, base_sha or "", str(bundle_path), bundle_sha256), ctx.canary_values, ctx.canary_paths):
            self.suspend_employee(
                ctx.employee_id, reason="Canary string detected in git push request", trigger="canary"
            )
            raise BrokerError("suspended", "Canary string detected in git push request")
        expected_prefix = f"atlas/{ctx.employee}/"
        if not branch.startswith(expected_prefix) or not _is_safe_branch_name(branch):
            raise BrokerError("scope_denied", f"Refusing push outside {expected_prefix!r}: {branch!r}")
        if redact_secrets(branch) != branch:
            raise BrokerError("scope_denied", "Potential secret detected in git branch name")

        call_id = f"push-{uuid.uuid4().hex[:12]}"
        cancel_ev = threading.Event()
        proc_holder: list[subprocess.Popen] = []
        client_close_holder: list[Callable[[], None]] = []

        def _cancel_push() -> None:
            cancel_ev.set()
            for fn in list(client_close_holder):
                try:
                    fn()
                except Exception:  # noqa: BLE001
                    pass
            for proc in list(proc_holder):
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                except Exception:  # noqa: BLE001
                    try:
                        proc.terminate()
                    except Exception:  # noqa: BLE001
                        pass

        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        push_susp_info: tuple[str, str, str, list[Callable[[], None]]] | None = None
        push_cancel_reads: list[Callable[[], None]] = []
        with st.state_lock:
            eff, eff_settings, budget_cap = self._verify_active_decisions_and_suspension(ctx, st)
            self._enforce_broker_hire_checks(ctx, eff_settings, eff, surface="outbound", target=repo)
            targets = list((eff.latest_hire or {}).get("payload", {}).get("targets", []))
            if repo not in targets:
                raise BrokerError("scope_denied", f"Repository {repo!r} not in signed hire targets")
            if lifecycle_gen != st.lifecycle_gen:
                raise BrokerError(
                    "unapproved_task",
                    f"Task {task_id} lifecycle_gen={lifecycle_gen} does not match current generation {st.lifecycle_gen}",
                )
            try:
                approved_push_task = self.task_starts.validate_active_task(
                    task_id=task_id,
                    session_id=session_id,
                    employee_id=ctx.employee_id,
                    lifecycle_gen=lifecycle_gen,
                    repo=repo,
                    action="git_push",
                    now=self.clock(),
                )
            except UnapprovedTaskError as exc:
                raise BrokerError(exc.code, str(exc)) from exc
            push_susp_info = self._check_connector_budget_and_pending_unlocked(
                eff, eff_settings, budget_cap, st, task=approved_push_task, session_id=session_id
            )
            if push_susp_info is None:
                call_gen = st.lifecycle_gen
                st.in_flight[call_id] = _cancel_push
                st.active_writes[task_id] = st.active_writes.get(task_id, 0) + 1
                st.task_write_epoch[task_id] = st.task_write_epoch.get(task_id, 0) + 1
                push_cancel_reads = list(st.task_in_flight_reads.pop(task_id, {}).values())

        for cancel_read in push_cancel_reads:
            try:
                cancel_read()
            except Exception:  # noqa: BLE001
                pass

        if push_susp_info is not None:
            err_code, susp_reason, susp_trigger, handles = push_susp_info
            if susp_trigger == "__task_cap__":
                self._invoke_cancel_handles(handles)
                self._sweep_cached_read_leases(ctx, rev_client=rev_client, task_id=task_id)
                raise BrokerError(err_code, susp_reason)
            self._finalize_suspension(ctx, st, handles=handles, reason=susp_reason, trigger=susp_trigger)
            raise BrokerError(err_code, susp_reason)

        emp_mirror_root = ctx.git_mirror_dir or (self.mirrors_root / ctx.employee)
        staging_dir = emp_mirror_root / ".staging"
        lease_id = ""
        verified_401 = False
        push_body_err: BaseException | None = None
        try:
            mirror_dir = _resolve_repo_mirror_dir(emp_mirror_root, repo)
            if staging_dir.is_symlink():
                raise BrokerError("scope_denied", f"Owner staging dir cannot be a symlink: {staging_dir}")
            staging_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(staging_dir, 0o700)

            self._sweep_cached_read_leases(ctx, rev_client=rev_client, task_id=task_id)

            with self._get_mirror_lock(st, repo):
                _verify_mirror_origin(mirror_dir, repo)
                os.chmod(mirror_dir, 0o700)
                temp_ref = ""
                staged_path: Path | None = None
                inner_body_err: BaseException | None = None
                try:
                    try:
                        task_root = ctx.employee_dir / "work" / "tasks" / task_id
                        staged = stage_and_verify_bundle(
                            bundle_path=bundle_path,
                            allowed_outbound_dir=task_root / ".outbound",
                            staging_dir=staging_dir,
                            call_id=call_id,
                            expected_sha256=bundle_sha256,
                            task_root=task_root,
                        )
                        staged_path = staged if isinstance(staged, Path) else None
                        if base_sha is None:
                            base_proc = subprocess.run(
                                hardened_git_argv(mirror_dir, "rev-parse", "HEAD"),
                                env=clean_git_env(),
                                capture_output=True,
                                text=True,
                                encoding="utf-8",
                                errors="replace",
                                timeout=15,
                            )
                            if base_proc.returncode != 0:
                                raise BundleRejectionError("missing_base", "Owner mirror lacks HEAD commit")
                            base_sha = base_proc.stdout.strip()
                        inspected = inspect_and_unbundle(
                            mirror_dir=mirror_dir,
                            staged_bundle=staged,
                            employee_name=ctx.employee,
                            expected_branch=branch,
                            base_sha=base_sha,
                            call_id=call_id,
                            canary_values=ctx.canary_values,
                        )
                        temp_ref = inspected.temp_ref
                    except BundleRejectionError as exc:
                        if exc.code == "canary_detected":
                            self.suspend_employee(
                                ctx.employee_id,
                                reason="Canary string detected in committed file history",
                                trigger="canary",
                            )
                        raise BrokerError("scope_denied", f"Bundle rejected ({exc.code}): {exc}") from exc

                    if cancel_ev.is_set():
                        raise BrokerError("suspended", "Push cancelled")

                    perms = _github_permissions_for_action("git_push")
                    lease_id = f"lease_{uuid.uuid4().hex[:12]}"
                    token, exp = self._mint_installation_token(
                        ctx, repo=repo, permissions=perms, close_holder=client_close_holder, cancel_ev=cancel_ev
                    )
                    self._record_minted_lease_or_revoke(
                        rev_client=rev_client,
                        token=token,
                        lease_id=lease_id,
                        ctx=ctx,
                        task_id=task_id,
                        session_id=session_id,
                        lifecycle_gen=call_gen,
                        connector="github",
                        repos=[repo],
                        permissions=perms,
                        issued_at=self.clock(),
                        expires_at=exp,
                        cache_read_only=False,
                    )
                    revoke_err: Exception | None = None
                    try:
                        if cancel_ev.is_set():
                            raise BrokerError("suspended", "Push cancelled")
                        remote_target = f"https://github.com/{repo}.git"
                        with _OneShotAskpassPipe(token, staging_dir=staging_dir) as askpass:
                            env = {
                                **clean_git_env(),
                                "GIT_ASKPASS": str(askpass.script_path),
                                "ATLAS_ASKPASS_FD": str(askpass.read_fd),
                                "GIT_TERMINAL_PROMPT": "0",
                            }
                            argv = hardened_git_argv(
                                mirror_dir,
                                "push",
                                "--no-verify",
                                remote_target,
                                f"{inspected.temp_ref}:refs/heads/{branch}",
                            )
                            if ctx.git_push_runner is not None:
                                rc, err_msg = ctx.git_push_runner(mirror_dir, argv, env, cancel_ev)
                                askpass.close_parent_fd()
                                if rc != 0 or cancel_ev.is_set():
                                    raise BrokerError("internal_error", f"git push failed: {mask_everything(err_msg)}")
                            else:
                                proc = subprocess.Popen(
                                    argv,
                                    env=env,
                                    stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE,
                                    text=True,
                                    encoding="utf-8",
                                    errors="replace",
                                    close_fds=True,
                                    pass_fds=(askpass.read_fd,),
                                    start_new_session=True,
                                )
                                askpass.close_parent_fd()
                                proc_holder.append(proc)
                                try:
                                    out, err = proc.communicate(timeout=60)
                                except subprocess.TimeoutExpired as exc:
                                    try:
                                        os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                                    except OSError:
                                        proc.terminate()
                                    try:
                                        proc.communicate(timeout=2)
                                    except subprocess.TimeoutExpired:
                                        try:
                                            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                                        except OSError:
                                            proc.kill()
                                        proc.communicate()
                                    raise BrokerError("internal_error", "git push timed out") from exc
                                if proc.returncode != 0 or cancel_ev.is_set():
                                    raise BrokerError(
                                        "internal_error", f"git push failed: {mask_everything((err or out).strip())}"
                                    )
                    finally:
                        try:
                            verified_401 = self.lease_store.revoke_lease_verified_401(
                                lease_id, revocation_client=rev_client
                            )
                        except Exception as exc:  # noqa: BLE001
                            revoke_err = exc
                    if revoke_err is not None:
                        raise BrokerError(
                            "internal_error", f"Failed revoking push lease: {mask_everything(str(revoke_err))}"
                        ) from revoke_err
                    with st.state_lock:
                        if (
                            cancel_ev.is_set()
                            or st.offboarding_sealed
                            or st.lifecycle_gen != call_gen
                            or st.admission_state != "active"
                        ):
                            raise BrokerError("suspended", "Push invalidated by suspension or offboarding")

                    return BrokerConnectorReply(
                        ok=True,
                        status="pushed",
                        lease_id=lease_id,
                        ref=f"refs/heads/{branch}",
                        verified_401=verified_401,
                        payload={
                            "tip_sha": inspected.tip_sha,
                            "commit_count": inspected.commit_count,
                            "flagged_files": list(inspected.flagged_files),
                        },
                    )
                except BaseException as exc:
                    inner_body_err = exc
                    raise
                finally:
                    if staged_path is not None:
                        try:
                            staged_path.unlink(missing_ok=True)
                        except OSError:
                            pass
                    if temp_ref:
                        try:
                            cleanup_temp_ref(mirror_dir, temp_ref)
                        except Exception as exc:  # noqa: BLE001
                            cleaned_err = mask_everything(str(exc))
                            if inner_body_err is None:
                                raise BrokerError(
                                    "internal_error", f"Failed cleaning staging ref {temp_ref}: {cleaned_err}"
                                ) from exc
                            if isinstance(inner_body_err, BrokerError):
                                raise BrokerError(
                                    inner_body_err.code,
                                    f"{inner_body_err} [staging ref cleanup failed: {cleaned_err}]",
                                ) from inner_body_err
                            raise BrokerError(
                                "internal_error",
                                f"{mask_everything(str(inner_body_err))} [staging ref cleanup failed: {cleaned_err}]",
                            ) from inner_body_err
        except BaseException as exc:
            push_body_err = exc
            raise
        finally:
            post_push_sweep_err: BaseException | None = None
            with st.state_lock:
                rem = st.active_writes.get(task_id, 0) - 1
                if rem > 0:
                    st.active_writes[task_id] = rem
                else:
                    st.active_writes.pop(task_id, None)
                st.task_write_epoch[task_id] = st.task_write_epoch.get(task_id, 0) + 1
                st.in_flight.pop(call_id, None)
                st.drain_cond.notify_all()
            try:
                self._sweep_cached_read_leases(ctx, rev_client=rev_client, task_id=task_id)
            except BaseException as exc:  # noqa: BLE001
                post_push_sweep_err = exc
            if post_push_sweep_err is not None and push_body_err is None:
                raise post_push_sweep_err

    def revoke_task_leases(self, *, employee_id: str, task_id: str) -> OffboardHookResult:
        ctx = self._get_context(employee_id)
        st = self._get_state(employee_id)
        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        with st.state_lock:
            cancel_reads = self._cancel_task_reads_unlocked(st, task_id, prune_if_idle=True)
        self._invoke_cancel_handles(cancel_reads)
        try:
            self.lease_store.cached_read_lease_ids(employee_id=employee_id, task_id=task_id)
            revoked = self.lease_store.recover_and_revoke_all(
                revocation_client=rev_client, employee_id=employee_id, task_id=task_id
            )
            return OffboardHookResult(ok=True, detail="revoked task leases", items=tuple(revoked))
        except Exception as exc:  # noqa: BLE001
            return OffboardHookResult(ok=False, detail=mask_everything(str(exc)))

    # --- BrokerHook for L2 offboarding (§6.3.4 / §11) ------------------------------------------------------

    def quiesce_and_seal(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        """Close broker admission, cancel & drain in-flight calls without holding lock over I/O, settle, and seal usage."""
        del frozen_plan
        ctx = self._get_context(employee_id)
        st = self._get_state(employee_id)
        with st.state_lock:
            st.admission_state = "offboarding"
            st.lifecycle_gen += 1
            handles = list(st.in_flight.values())
        for cancel in handles:
            try:
                cancel()
            except Exception:  # noqa: BLE001
                pass

        deadline = time.monotonic() + 10.0
        with st.state_lock:
            while st.in_flight:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return OffboardHookResult(
                        ok=False,
                        detail=f"Timed out waiting for in-flight broker calls to drain: {list(st.in_flight)}",
                    )
                st.drain_cond.wait(timeout=rem)

            # Settle any remaining pending_call conservatively before L2 Step 5 export (fail closed on integrity error)
            try:
                self.task_starts.stop_employee_active_tasks(ctx.employee_id, finished_at=self.clock())
                u_state = usage.read_usage_state_checked(ctx.settings)
                if u_state is not None:
                    for cid in list((u_state.get("pending_calls") or {}).keys()):
                        usage.reconcile_pending_call(ctx.settings, call_id=cid, book_conservative=True)
                usage.seal_usage(ctx.settings)
            except Exception as exc:  # noqa: BLE001
                return OffboardHookResult(
                    ok=False,
                    detail=f"Failed settling or sealing usage before offboard export: {mask_everything(str(exc))}",
                )
            st.offboarding_sealed = True
            st.admission_state = "offboarded"
        return OffboardHookResult(ok=True, detail="broker quiesced, drained, settled, and usage sealed")

    def revoke_all_leases(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        del frozen_plan
        ctx = self._get_context(employee_id)
        rev_client = ctx.revocation_client or UrllibRevocationHttpClient(ctx.github_api_base)
        try:
            self.lease_store.cached_read_lease_ids(employee_id=employee_id)
            revoked = self.lease_store.recover_and_revoke_all(
                revocation_client=rev_client, employee_id=employee_id
            )
            return OffboardHookResult(ok=True, detail="revoked and 401-verified all leases", items=tuple(revoked))
        except Exception as exc:  # noqa: BLE001
            return OffboardHookResult(ok=False, detail=mask_everything(str(exc)))

    def remove_mirrors(self, employee_id: str, frozen_plan: dict[str, Any]) -> OffboardHookResult:
        del frozen_plan
        ctx = self._get_context(employee_id)
        removed: list[str] = []
        mirror_dir = ctx.git_mirror_dir or (self.mirrors_root / ctx.employee)
        if mirror_dir.is_symlink():
            return OffboardHookResult(ok=False, detail=f"Refusing to remove symlink mirror: {mirror_dir}")
        if mirror_dir.exists():
            real_root = Path(os.path.realpath(self.mirrors_root))
            real_mirror = Path(os.path.realpath(mirror_dir))
            if real_mirror == real_root or real_root not in real_mirror.parents:
                return OffboardHookResult(ok=False, detail=f"Mirror path {mirror_dir} escapes mirrors_root")
            try:
                shutil.rmtree(mirror_dir)
            except OSError as exc:
                return OffboardHookResult(ok=False, detail=f"Failed removing mirror {mirror_dir}: {exc}")
            removed.append(str(mirror_dir))

        staging_root = self.control_dir / "staging"
        staging_dir = staging_root / ctx.employee
        if staging_dir.is_symlink():
            return OffboardHookResult(ok=False, detail=f"Refusing to remove symlink staging dir: {staging_dir}")
        if staging_dir.exists():
            real_staging_root = Path(os.path.realpath(staging_root))
            real_staging = Path(os.path.realpath(staging_dir))
            if real_staging == real_staging_root or real_staging_root not in real_staging.parents:
                return OffboardHookResult(ok=False, detail=f"Staging path {staging_dir} escapes staging root")
            try:
                shutil.rmtree(staging_dir)
            except OSError as exc:
                return OffboardHookResult(ok=False, detail=f"Failed removing staging dir {staging_dir}: {exc}")
            removed.append(str(staging_dir))

        if not removed:
            return OffboardHookResult(ok=True, detail="no mirror or staging directory present")
        return OffboardHookResult(ok=True, detail=f"removed {len(removed)} mirror/staging path(s)", items=tuple(removed))
