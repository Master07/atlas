from __future__ import annotations
from .providers.errors import redact_secrets

import hashlib
import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .taint import url_parts
from .logs import DEFAULT_MAX_BYTES, append_log

DECISIONS = {"allow", "session", "deny", "allow_read"}

#: Tools that always need a human decision. Teaching or forgetting a skill can
#: never be auto-approved (not even in full-auto mode or via auto_approve) and
#: can never be session-granted ("always allow"). Enforced in
#: :func:`atlas.safety.policy.decide` so every surface inherits it.
ALWAYS_ASK_TOOLS = frozenset({"skill_propose", "skill_forget", "tool_propose"})


def is_session_grantable(tool_name: str) -> bool:
    """Whether the "Allow session" option may be offered for a tool."""
    return (
        tool_name not in ALWAYS_ASK_TOOLS
        and not tool_name.startswith(("security_", "learned_"))
        and tool_name != "shell_run"
    )


@dataclass
class Confirmation:
    tool: str
    question: str
    args: dict = field(default_factory=dict)
    reason: str = ""
    # Full review text for tools whose args don't show what they do — currently
    # the rendered SKILL.md (or its diff) for skill_propose. Always displayed
    # untruncated: truncation here would hide what the user is approving.
    preview: str = ""
    risk: str = "confirm"
    session_id: str | None = None
    tainted: bool = False
    tainted_args: list[str] = field(default_factory=list)
    query_has_tainted_text: bool = False
    approval_decision: str | None = None
    call_id: str | None = None
    kind: str = ""
    manifest: dict = field(default_factory=dict)
    os_sandbox: dict = field(default_factory=dict)
    description: str = ""
    code: str = ""
    input_descriptions: dict = field(default_factory=dict)
    display_name: str = ""
    operation: str = ""
    target: str = ""
    in_workspace: bool = False
    content: str = ""
    content_truncated: bool = False
    # Atlas's own browser (P4e): the page, the outlined screenshot, and why it needs care.
    browser_url: str = ""
    screenshot: str = ""
    always_ask: str = ""
    # A background task's request (P5a): shown with the task's title in Waiting for you.
    task_id: str | None = None
    task_title: str = ""


def input_lines(args: dict, descriptions: dict | None = None) -> str:
    """Plain labelled inputs shared by local and remote text surfaces."""
    def value_text(value):
        if value is None:
            return "Not supplied"
        if isinstance(value, bool):
            return "Yes" if value else "No"
        if isinstance(value, list):
            return ", ".join(value_text(v) for v in value) or "None"
        if isinstance(value, dict):
            return input_lines(value)
        return str(value)
    lines = []
    for key, value in args.items():
        label = key.replace('_', ' ').replace('-', ' ')
        lines.append(f"{label[:1].upper() + label[1:]}: {value_text(value)}")
        if (descriptions or {}).get(key):
            lines.append(descriptions[key])
    return "\n".join(lines) or "No inputs"


def protection_text(state: str, reason: str) -> str:
    if state != "on":
        return "Extra protection: not available on this computer. Atlas's own checks still apply."
    computer = "macOS" if "macos" in reason.lower() else "This computer"
    return (f"Extra protection: on. {computer} keeps this tool away from the network "
            "and from files outside its own folder.")


def format_confirmation(confirmation: Confirmation) -> str:
    """Render a confirmation as text: tool, then each arg, then the reason."""
    if confirmation.kind in {"tool_propose", "learned_call", "tool_operation"}:
        return redact_secrets(confirmation.question)
    lines = [confirmation.tool]
    for key, value in confirmation.args.items():
        text = redact_secrets(str(value))
        if len(text) > 300:
            text = text[:300] + "…"
        lines.append(f"  {key}: {text}")
    if confirmation.reason:
        lines.append(f"({confirmation.reason})")
    if confirmation.preview:
        lines.append("preview:")
        lines.append(confirmation.preview)
    return redact_secrets("\n".join(lines))


def _grantable(confirmation: Confirmation) -> bool:
    """Only non-security, non-shell, non-skill calls may be granted for a session.

    A background task's requests are never grantable: a task asks every time it writes outside its folders (P5a).
    """
    if confirmation.task_id is not None:
        return False
    return confirmation.kind not in {"tool_propose", "learned_call", "tool_operation", "browser_action",
                                     "browser_site"} and (
        is_session_grantable(confirmation.tool))


def _args_hash(args: dict) -> str:
    payload = json.dumps(args, sort_keys=True, default=str)
    return hashlib.sha1(payload.encode()).hexdigest()[:12]


def _grant_key(confirmation: Confirmation) -> str:
    return f"{confirmation.session_id}:{confirmation.tool}:{_args_hash(confirmation.args)}"


def redact_args(args: dict) -> dict:
    """The shape of each argument: its type and how long it is, never the value.

    The activity log uses this, and a job approval uses it once the card is no
    longer waiting. Must never copy an argument's own characters.
    """
    return {
        str(key): f"<{type(value).__name__}:{len(str(value))}>"
        for key, value in args.items()
    }


_redact_args = redact_args


@dataclass
class Approval:
    id: str
    surface: str
    confirmation: Confirmation
    requester: str | None = None
    created_at: float = field(default_factory=time.time)
    decision: str | None = None
    event: threading.Event = field(default_factory=threading.Event)
    timeout: float | None = None  # this request's own wait, when it differs from the broker's


class ApprovalBroker:
    """Gates confirm-risk tools for remote surfaces.

    Decisions: ``allow`` (once) | ``session`` (grant this tool for the session) | ``deny``.
    Security scans are never session-granted and can be blocked per surface.
    A timeout counts as ``deny``.
    """

    def __init__(
        self,
        timeout: float = 300.0,
        log_path: Path | None = None,
        allow_mutations: tuple[str, ...] = ("web", "telegram"),
        allow_security: tuple[str, ...] = (),
        max_log_bytes: int = DEFAULT_MAX_BYTES,
    ) -> None:
        self.on_event = lambda kind, data, session_id: None
        self.timeout = timeout
        self.log_path = log_path
        self.max_log_bytes = max_log_bytes
        self.allow_mutations = set(allow_mutations)
        self.allow_security = set(allow_security)
        self._lock = threading.Lock()
        self._pending: dict[str, Approval] = {}
        self._grants: set[str] = set()

    def decide(
        self,
        surface: str,
        confirmation: Confirmation,
        notify=None,
        requester: str | None = None,
        stop: threading.Event | None = None,
        timeout: float | None = None,
        on_wait=None,
    ) -> bool:
        """Ask and wait. `timeout` overrides the broker's (a background task waits longer, P5a); `on_wait(True)`
        is called when the wait for a person starts and `on_wait(False)` when it ends."""
        result = self._decide(surface, confirmation, notify, requester, stop, timeout, on_wait)
        confirmation.approval_decision = result
        self._log(surface, confirmation, result)
        return result in {"allow", "session", "allow_read"}

    def _decide(
        self, surface: str, confirmation: Confirmation, notify, requester: str | None,
        stop: threading.Event | None = None, timeout: float | None = None, on_wait=None,
    ) -> str:
        is_security = confirmation.tool.startswith("security_")
        grantable = _grantable(confirmation)

        if is_security and surface not in self.allow_security:
            return "blocked-security"
        if not is_security and surface not in self.allow_mutations:
            return "blocked-mutation"
        if grantable and _grant_key(confirmation) in self._grants:
            return "allow"  # this exact call was granted for the session

        approval = Approval(
            id=uuid.uuid4().hex[:8],
            surface=surface,
            confirmation=confirmation,
            requester=requester,
            timeout=timeout,
        )
        with self._lock:
            self._pending[approval.id] = approval
        self._emit("approval", self.payload(approval), confirmation.session_id)
        try:
            if notify is not None:
                notify(approval)
            if on_wait is not None:
                on_wait(True)
            completed = False
            try:
                completed = self._wait(approval, stop, timeout)
            finally:
                if on_wait is not None:
                    # Tell the caller how it ended: a request that timed out doesn't need to run anything.
                    on_wait(False, approval.decision if completed and approval.decision else "timeout")
        finally:
            with self._lock:
                self._pending.pop(approval.id, None)

        result = approval.decision if (completed and approval.decision) else "timeout"
        self._emit("approval_resolved", {"id": approval.id, "decision": result}, confirmation.session_id)
        if result == "session" and grantable:
            self._grants.add(_grant_key(confirmation))
        return result

    def _wait(self, approval: Approval, stop: threading.Event | None, timeout: float | None = None) -> bool:
        """Wait for a decision; a Stop on the run declines the approval at once."""
        timeout = self.timeout if timeout is None else timeout
        if stop is None:
            return approval.event.wait(timeout)
        give_up = time.monotonic() + timeout
        while not approval.event.wait(max(0.0, min(0.1, give_up - time.monotonic()))):
            if stop.is_set():
                with self._lock:
                    if approval.decision is None:
                        approval.decision = "deny"
                        approval.event.set()
                return True
            if time.monotonic() >= give_up:
                return False
        return True

    def withdraw_session(self, session_id: str) -> int:
        """Decline every request still waiting from this conversation (a task that ended). Returns how many."""
        withdrawn = 0
        with self._lock:
            for approval in self._pending.values():
                if approval.confirmation.session_id == session_id and approval.decision is None:
                    approval.decision = "deny"
                    approval.event.set()
                    withdrawn += 1
        return withdrawn

    def clear_session(self, session_id: str) -> None:
        with self._lock:
            prefix = f"{session_id}:"
            self._grants = {grant for grant in self._grants if not grant.startswith(prefix)}

    def resolve(
        self, approval_id: str, decision: str, requester: str | None = None
    ) -> bool:
        """Record a decision on a pending approval.

        ``allow_read`` is stored only for a website card that asks to read and
        act, and that check uses the same lock as the decision. Refuses it on
        any other card and leaves that card pending. A decision that is not
        one of the known ones is stored as deny.

        Must never raise a website's level, and must never decide an approval
        that already has an answer or has expired.
        """
        if decision not in DECISIONS:
            decision = "deny"
        with self._lock:
            approval = self._pending.get(approval_id)
            wait = self.timeout if approval is None or approval.timeout is None else approval.timeout
            if approval is None or approval.decision is not None or time.time() >= approval.created_at + wait:
                return False
            if approval.requester is not None and requester != approval.requester:
                return False
            if decision == "session" and not _grantable(approval.confirmation):
                raise ValueError("This action asks every time. Choose Allow this time or Don't allow.")
            if decision == "allow_read":
                # Same lock as the decision: the card checked is the card decided.
                # Must never store this decision for any other tool, and must
                # never raise a level.
                conf = approval.confirmation
                args = conf.args if isinstance(conf.args, dict) else {}
                if conf.tool != "browser_allow_site" or conf.kind != "browser_site":
                    raise ValueError("That decision does not apply here.")
                if args.get("level") != "act":
                    raise ValueError("This already asks only to read.")
            approval.decision = decision
            approval.event.set()
            return True

    def _emit(self, kind, data, session_id):
        try:
            self.on_event(kind, data, session_id)
        except Exception:
            pass

    def payload(self, a):
        c = a.confirmation
        return dict(id=a.id, surface=a.surface, tool=c.tool, args=c.args, call_id=c.call_id,
                    risk=c.risk, reason=c.reason, question=c.question, preview=c.preview,
                    kind=c.kind, manifest=c.manifest, os_sandbox=c.os_sandbox,
                    description=c.description, code=c.code,
                    input_descriptions=c.input_descriptions, display_name=c.display_name,
                    operation=c.operation, target=c.target,
                    in_workspace=c.in_workspace, content=c.content, content_truncated=c.content_truncated,
                    grantable=_grantable(c), created_at=a.created_at,
                    expires_at=a.created_at + (self.timeout if a.timeout is None else a.timeout),
                    session_id=c.session_id, task_id=c.task_id, task_title=c.task_title,
                    url_parts=url_parts(c.args), tainted=c.tainted,
                    tainted_args=c.tainted_args, query_has_tainted_text=c.query_has_tainted_text,
                    browser_url=c.browser_url, screenshot=c.screenshot, always_ask=c.always_ask)

    def list_pending(self) -> list[dict]:
        with self._lock:
            return [self.payload(a) for a in self._pending.values()]

    def _log(self, surface: str, confirmation: Confirmation, decision: str) -> None:
        if self.log_path is None:
            return
        from .providers.errors import redact_values

        # Redact the record itself, keys included, before serialising (see audit.write).
        append_log(
            self.log_path,
            json.dumps(redact_values(
                {
                    "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                    "surface": surface,
                    "tool": confirmation.tool,
                    "decision": decision,
                    "args": _redact_args(confirmation.args),
                    "args_hash": _args_hash(confirmation.args),
                }
            )),
            self.max_log_bytes,
        )
