from __future__ import annotations
from ..providers.errors import redact_payload, redact_secrets

import difflib
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Callable

from ..approvals import Confirmation
from ..taint import flags
from ..config import Settings
from ..platform.base import effective_platform
from ..providers.base import LLMClient, ToolCall
from ..providers.errors import ModelError, redact_messages, report_unexpected, sanitize
from ..safety import confirm as default_confirm
from ..safety import decide
from ..skills.model import Skill, SkillError, SkillNotFound, build_skill, render
from ..skills.provenance import (
    TEACH_FIRST_TURN_DENIAL,
    TRUSTED_OUTPUT_TOOLS,
    is_teach_request,
    user_message_allows_teaching,
)
from ..skills.record import build_from_session
from ..skills.runtime import coerce_inputs, execute_skill
from ..skills.store import SkillStore
from ..tools.base import Tool, invoke, tool_specs
from ..tools.streaming import CallStream, LiveOutput, call_stream
from ..usage import record as record_usage
from .memory import append_note
from .prompts import build_system_prompt
from .session import SessionStore

#: Atlas's own browser (P4e): actions that get a card, and what scheduled jobs may never do.
_BROWSER_ACT_TOOLS = frozenset({"browser_click", "browser_type", "browser_select"})
_BROWSER_NOT_UNATTENDED = _BROWSER_ACT_TOOLS | {"browser_allow_site"}

def _names_site(text: str, site: str) -> bool:
    """Whether text names the site or one of its subdomains as a whole name (``notlovable.dev`` doesn't count)."""
    import re

    site = site.lower()
    names = {site, site[4:]} if site.startswith("www.") else {site}
    return any(re.search(r"(?<![a-z0-9-])" + re.escape(name) + r"(?![a-z0-9-])", text.lower()) for name in names)


#: Result prefixes that mean a tool call didn't do its job.
NOT_OK = ("ERROR", "DENIED", "Tool not approved", "STOPPED")
#: The result of a call that Stop kept from starting.
STOPPED_BEFORE = "STOPPED by you before this ran."
#: What the limit guard is asked just before an approved tool runs: time and suspension only, no new step.
AFTER_APPROVAL = "after-approval"
#: Tools a background task can't use (P5a): teaching or removing routines and tools needs you in the conversation,
#: and routines themselves run in chat or as scheduled jobs (in live runs, models reached for unrelated routines).
TASK_FORBIDDEN = frozenset({"skill_propose", "skill_forget", "skill_use", "tool_propose", "task_propose"})


def _settings_bound_to_guard(settings: Any, guard: Any) -> Any:
    """E7: the agent's own copy of `settings`, naming the guard's control folder, owner keys and owner.

    The prompt and playbooks are loaded from the control folder in the agent's settings, while actions
    are checked against `guard`; binding both to the guard's folder, in a copy the caller can't change
    afterwards, means the agent can never follow one hire's pack while authorised by another's.
    """
    update: dict[str, Any] = {"control_dir": Path(guard.control_dir)}
    if getattr(guard, "owner_keys_path", None) is not None:
        update["owner_keys_path"] = Path(guard.owner_keys_path)  # the keys the actions are checked with
    if getattr(guard, "expected_owner_uid", None) is not None:
        update["expected_owner_uid"] = int(guard.expected_owner_uid)  # the owner the actions expect
    emp = settings.employee.model_copy(update=update, deep=True)
    return settings.model_copy(update={"employee": emp}, deep=True)


def task_forbidden(settings) -> frozenset[str]:
    """The tools a background task can't use. An employee works only in tasks and its signed playbooks are
    read through skill_use (served read-only from its role pack, through the normal tool gate), so an
    employee keeps skill_use; teaching and removing routines stay forbidden (E7)."""
    if getattr(getattr(settings, "employee", None), "enabled", False):
        return TASK_FORBIDDEN - {"skill_use"}
    return TASK_FORBIDDEN
# Tools whose results are Atlas's own words, not text from outside: proposing a task echoes the task back, and that
# echo must not make the next proposal look like it came from a page or a file.
OWN_RESULTS = frozenset({"task_propose"})
#: The reply that ends a run the user stopped.
STOPPED_REPLY = "Stopped at your request."


class Agent:
    """A tool-calling agent loop over a normalized LLM client."""

    def __init__(
        self,
        client: LLMClient,
        settings: Settings,
        store: SessionStore,
        tools: list[Tool],
        echo: Callable[[str], None] = print,
        confirm_fn: Callable[[str], bool] = default_confirm,
        confirm_detail_fn: Callable[[Confirmation], bool] | None = None,
        max_turns: int | None = None,
        interactive: bool = True,
        on_event: Callable[[str, dict], None] | None = None,
        surface: str = "cli",
        stream_output: Callable[[str, str], None] | None = None,
        employee_guard: Any = None,
    ) -> None:
        if employee_guard is not None and getattr(getattr(settings, "employee", None), "enabled", False):
            settings = _settings_bound_to_guard(settings, employee_guard)
        self.employee_guard = employee_guard
        self.on_event = on_event or (lambda kind, data: None)
        # Live command output for a terminal: (stream, line), already held back and masked.
        self.stream_output = stream_output
        # Set by the cockpit's session manager for each run; Stop sets it.
        self.stop_event: threading.Event | None = None
        self.surface = surface
        self.client = client
        self.settings = settings
        try:
            from ..lifecycle.identity import ensure_install_identity
            from ..lifecycle.offboard_plan import offboarding_block_reason
            from ..lifecycle.records_volume import ensure_records_dir, is_external_volume_path

            if offboarding_block_reason(settings) is None:
                ensure_install_identity(settings)
                if not is_external_volume_path(settings.records_root):
                    ensure_records_dir(settings.records_root)
        except OSError:
            pass
        self.store = store
        self.tools = tools
        self.echo = echo
        self.confirm_fn = confirm_fn
        self.confirm_detail_fn = confirm_detail_fn
        self.max_turns = max_turns or settings.max_turns
        # False in unattended contexts (scheduler jobs): skill_propose and
        # skill_forget are denied outright there — a job can never teach.
        self.interactive = interactive
        self.session_id: str | None = None
        # Set when this agent runs a background task (P5a): no task_propose inside a task.
        self.task_id: str | None = None
        # Where relative paths and commands start: the task's own folder for a task, else the workspace.
        self.home_dir: Path | None = None
        # A task's limits (P5a): called before every model call ("model") and tool call (the tool's name).
        # A reason means stop now; it's kept in stop_reason.
        self.guard: Callable[[str], str | None] | None = None
        self.stop_reason: str | None = None
        # How the last run ended, for a background task's record (P5a): None, "turns" or "error".
        self.ended_by: str | None = None
        self.messages: list[dict] = []
        self._ended = False
        # Tool narrowing while a skill is active: allowed_tools of the running
        # skill (intersected across nesting, so it can never widen). Cleared
        # when run() returns; None means the full set.
        self._narrowed: frozenset[str] | None = None
        self._active_skill: str | None = None
        # Stack of currently executing skills (outermost first). A nested
        # skill_use of a name already on the stack — or deeper than 3 — is
        # refused instead of recursing until the interpreter gives up.
        self._skill_stack: list[str] = []
        # Tools that ran since the last user message (provenance gate input).
        # Skill steps run through _execute too, so they count as tool runs.
        self._turn_tools: list[str] = []
        self._tool_result_record = ""
        # Outside-sourced task goal taint (A4 §8.4): persists across Agent._run() clears and resumes.
        self.task_outside: bool = False
        self._task_outside_text: str = ""
        # Tool results that aren't Atlas's own refusals or errors, for the whole conversation (a page read
        # in one turn can steer the next): the "came from outside" warning on a site card.
        self._outside_text = ""
        # `atlas teach` parks an editor-revised proposal here: the approved
        # save uses it instead of the model's original. Cleared after each use.
        self._proposal_override: Skill | None = None
        self._audit_stack = []
        self._loaded_groups: set[str] = set()  # on-demand groups loaded for this conversation (T1)

    def _employee_chat_call(self, messages, specs):
        """Serialize, budget-gate, journal pending_call, execute, and commit usage under employee lock."""
        from decimal import Decimal
        import inspect
        from .. import usage
        from ..lifecycle import suspension
        from ..lifecycle.triggers import (
            _call_serial_lock,
            check_budget,
            check_budget_before_action,
            estimate_employee_call_cost_usd,
        )

        settings, client, session_id = self.settings, self.client, self.session_id
        call_id = f"chat-{uuid.uuid4().hex[:12]}"
        est = estimate_employee_call_cost_usd(settings, messages, specs=specs)
        max_out = int(getattr(settings.employee, "max_output_tokens", 1024) or 1024)
        sig = inspect.signature(client.chat)
        accepts_max = "max_tokens" in sig.parameters or any(
            p.kind is inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values()
        )
        if not accepts_max:
            return ("stopped", "This model client cannot enforce the employee output limit")
        try:
            with _call_serial_lock(settings):
                if self._stopped():
                    return ("stopped", self.stop_reason or STOPPED_REPLY)
                reason = check_budget_before_action(settings)
                if reason is not None:
                    return ("stopped", reason)
                budget = Decimal(str(settings.lifecycle.monthly_budget_usd))
                try:
                    current = usage.employee_month_spend(settings)
                except usage.UsageIntegrityError as exc:
                    reason = f"Usage accounting failed closed ({exc.code}): {exc.detail}"
                    suspension.suspend(settings, reason, by="trigger", trigger="budget")
                    return ("stopped", reason)
                if budget <= 0 or current + est > budget:
                    reason = f"Projected spend ${current + est:.4f} would exceed the ${budget:g} budget"
                    suspension.suspend(settings, reason, by="trigger", trigger="budget")
                    return ("stopped", reason)
                usage.register_active_call(settings, call_id, est)
                try:
                    usage.begin_pending_call(
                        settings,
                        call_id=call_id,
                        estimated_max_cost_usd=est,
                        session_id=session_id,
                    )
                except usage.UsageIntegrityError as exc:
                    reason = f"Usage accounting failed closed ({exc.code}): {exc.detail}"
                    suspension.suspend(settings, reason, by="trigger", trigger="budget")
                    return ("stopped", reason)

            reply = client.chat(messages, specs, max_tokens=max_out)
            try:
                with _call_serial_lock(settings):
                    record_usage(settings, client, reply, source="chat", session_id=session_id, call_id=call_id)
                    check_budget(settings, client, reply)
            except usage.UsageIntegrityError as exc:
                reason = f"Usage accounting failed closed ({exc.code}): {exc.detail}"
                suspension.suspend(settings, reason, by="trigger", trigger="budget")
                return ("stopped", reason)
            if getattr(reply, "usage", None) is None:
                return ("stopped", "Model response omitted usage counts; failing closed")
            return ("ok", reply)
        finally:
            usage.unregister_active_call(settings, call_id)

    def _chat(self, messages, specs):
        """One model call. With a stop signal, it runs in a helper thread so Stop (or a suspension) ends the run at
        once instead of waiting for the reply; then this returns None, and the abandoned reply is only recorded for
        cost when it arrives."""
        emp_mode = bool(getattr(getattr(self.settings, "employee", None), "enabled", False))
        stop = self.stop_event
        if stop is None:
            if not emp_mode:
                return self.client.chat(messages, specs)
            status, payload = self._employee_chat_call(messages, specs)
            if status == "stopped":
                self.stop_reason = self.stop_reason or payload
                self.stop_event = threading.Event()
                self.stop_event.set()
                return None
            return payload
        if stop.is_set():
            return None  # stopped while the request was being built: don't start it
        done, box = threading.Event(), {}
        client, settings, session_id = self.client, self.settings, self.session_id

        def call():
            try:
                if emp_mode:
                    box["emp_result"] = self._employee_chat_call(messages, specs)
                else:
                    box["reply"] = client.chat(messages, specs)
            except BaseException as exc:  # noqa: BLE001 - handed back to the caller below
                box["error"] = exc
            finally:
                done.set()

        threading.Thread(target=call, name="atlas-model-call", daemon=True).start()
        def record_late():
            done.wait()
            if "reply" in box:
                record_usage(settings, client, box["reply"], source="chat", session_id=session_id)
                from ..lifecycle.triggers import check_budget
                check_budget(settings, client, box["reply"])  # trigger A counts the late reply too

        while not done.wait(0.05):
            if stop.is_set():
                if not emp_mode:
                    threading.Thread(target=record_late, name="atlas-late-reply", daemon=True).start()
                return None
        if stop.is_set():
            # Stopped just as the reply (or an error) came in: the stop wins, so the run ends as stopped.
            if not emp_mode:
                threading.Thread(target=record_late, name="atlas-late-reply", daemon=True).start()
            return None
        if "error" in box:
            raise box["error"]
        if emp_mode:
            status, payload = box["emp_result"]
            if status == "stopped":
                self.stop_reason = self.stop_reason or payload
                stop.set()
                return None
            return payload
        return box["reply"]

    def _conversation_outside(self) -> str:
        """Outside text for the whole conversation. After a restart, or when the cockpit reopens the conversation in
        a fresh agent, it's rebuilt from the saved tool results, so a page read before still counts."""
        if not self._outside_text:
            results = [m.get("content") or "" for m in self.messages
                       if m.get("role") == "tool" and m.get("name") not in OWN_RESULTS]
            base = "\n".join(r for r in results if not r.startswith(NOT_OK))
            self._outside_text = base[-65536:]
        if self._task_outside_text:
            return (self._task_outside_text + "\n" + self._outside_text).strip()
        return self._outside_text

    def _stopped(self) -> bool:
        return self.stop_event is not None and self.stop_event.is_set()

    def _suspended(self) -> str | None:
        """The plain message when Atlas is suspended (lifecycle L1), else None."""
        from ..lifecycle.suspension import is_suspended, message
        return message(self.settings) if is_suspended(self.settings) else None

    def _refuse_suspended_run(self, user_text: str) -> str | None:
        """A run that starts while Atlas is suspended: recorded, answered plainly, and no model call is made."""
        reply = self._suspended()
        if reply is None:
            return None
        if self.session_id is None:
            self.new_session()
        self._emit("run_started")
        self._emit("message", role="user", text=user_text, message_index=len(self.messages))
        self.messages.append({"role": "user", "content": user_text})
        self.messages.append({"role": "assistant", "content": reply})
        self.store.save(self.session_id, self.messages)
        self._emit("message", role="assistant", text=reply, message_index=len(self.messages) - 1)
        self._emit("done", reply=reply, suspended=True)
        return reply

    def _guard_stops(self, what: str) -> bool:
        """True when Atlas is suspended (L1), employee budget/usage fails closed (A4), or a task limit says stop."""
        reason = self._suspended()
        if reason is None and getattr(getattr(self.settings, "employee", None), "enabled", False):
            from ..employees.runtime_guard import enforce_employee_pre_action

            if what in ("model", AFTER_APPROVAL):
                emp_surface = "task" if (self.task_id is not None or not self.interactive) else "interactive"
                gate = enforce_employee_pre_action(
                    surface=emp_surface,
                    settings=self.settings,
                    guard=self.employee_guard,
                    session_id=self.session_id,
                )
                if gate is not None and not gate.allowed:
                    reason = gate.detail
            else:
                gate = enforce_employee_pre_action(
                    surface="tool",
                    settings=self.settings,
                    guard=self.employee_guard,
                    tool_name=what,
                    session_id=self.session_id,
                )
                if gate is not None and not gate.allowed and gate.code in {
                    "hire_expired",
                    "suspended",
                    "budget_exhausted",
                    "task_budget_exhausted",
                    "budget_widening_required",
                    "tripwire_failed",
                    "offboarding_sealed",
                    "invalid_signature",
                    "employee_mode_disabled",
                    "owner_keys_missing",
                    "identity_mismatch",
                    "model_mismatch",
                    "invalid_settings",
                }:
                    reason = gate.detail
        if reason is None and getattr(getattr(self.settings, "employee", None), "enabled", False):
            check = what == "model" or what == AFTER_APPROVAL
            if not check:
                tool_obj = self._find_tool(what)
                check = tool_obj is None or tool_obj.risk != "safe"
            if check:
                from ..lifecycle.triggers import check_budget_before_action

                reason = check_budget_before_action(self.settings)
        if reason is None and self.guard is not None:
            reason = self.guard(what)
        if reason is None:
            return False
        self.stop_reason = self.stop_reason or reason
        if self.stop_event is None:
            self.stop_event = threading.Event()
        self.stop_event.set()
        return True

    def _finish_stopped(self) -> str:
        """End a run the user (or a task's limit) stopped. The history stays valid: every tool call has a result."""
        reply = f"Stopped: {self.stop_reason.rstrip('.')}." if self.stop_reason else STOPPED_REPLY
        self.messages.append({"role": "assistant", "content": reply})
        self.store.save(self.session_id, self.messages)
        self._emit("message", role="assistant", text=reply, message_index=len(self.messages) - 1)
        self._emit("done", reply=reply, stopped=True)
        return reply

    def _emit(self, kind: str, **data) -> None:
        try:
            payload = redact_payload(data)
            if getattr(getattr(self.settings, "employee", None), "enabled", False):
                from ..employees.runtime_guard import redact_canary_payload

                payload = redact_canary_payload(payload, self.settings, self.employee_guard)
            self.on_event(kind, payload)
        except Exception:
            pass

    def new_session(self) -> str:
        self.session_id = self.store.new()
        self._loaded_groups = set()
        self._outside_text = ""
        self.messages = [{"role": "system", "content": build_system_prompt(self.settings, self._current_tools())}]
        self._ended = False
        self.store.save(self.session_id, self.messages)
        return self.session_id

    def end_session(self) -> Path | None:
        """Append a short note about the last exchange to today's memory file (once)."""
        if (
            self._ended
            or not self.settings.memory_autolog
            or getattr(getattr(self.settings, "employee", None), "enabled", False)
            or self.session_id is None
        ):
            return None
        self._ended = True
        users = [
            m.get("content")
            for m in self.messages
            if m.get("role") == "user" and m.get("content")
        ]
        if not users:
            return None
        replies = [
            m.get("content")
            for m in self.messages
            if m.get("role") == "assistant" and m.get("content")
        ]
        last_user = str(users[-1])[:300]
        last_reply = str(replies[-1])[:500] if replies else ""
        note = f"- **{time.strftime('%H:%M')}** {last_user} → {last_reply}".strip()
        return append_note(self.settings.workspace, note)

    def resume(self, session_id: str) -> None:
        messages = self.store.load(session_id)
        if not messages:
            self.new_session()
            return
        self.session_id = session_id
        self._outside_text = ""
        if getattr(getattr(self.settings, "employee", None), "enabled", False):
            # An employee's instructions are rebuilt now, from Atlas and its signed role pack as they are
            # today: a saved session never carries old rules forward, and no system message saved in the
            # middle of the history survives (E7).
            messages = [{"role": "system", "content": build_system_prompt(self.settings, self._current_tools())}] + [
                m for m in messages if not (isinstance(m, dict) and m.get("role") in ("system", "developer"))
            ]
        self.messages = messages
        self.task_outside = False
        self._task_outside_text = ""
        try:
            from ..tasks.store import TaskStore

            for task in TaskStore(self.settings).list(include_cleared=True):
                if task.session_id == session_id and task.outside:
                    self.task_outside = True
                    self._task_outside_text = f"{task.title}\n{task.goal}"
                    break
        except Exception:  # noqa: BLE001 - session resume must fall back to message marker check
            pass
        if self.task_outside:
            for msg in messages:
                content = msg.get("content") if isinstance(msg, dict) else None
                if msg.get("role") == "user" and isinstance(content, str) and "[BEGIN UNTRUSTED TASK DATA]" in content:
                    self._task_outside_text = self._task_outside_text or content
                    break
        else:
            for msg in messages:
                content = msg.get("content") if isinstance(msg, dict) else None
                if msg.get("role") == "user" and isinstance(content, str) and "[BEGIN UNTRUSTED TASK DATA]" in content:
                    self.task_outside = True
                    self._task_outside_text = content
                    break
        self.restore_loaded_groups()

    def restore_loaded_groups(self) -> None:
        """Groups that tools_more loaded earlier in this conversation stay loaded when it is reopened (a resumed
        session, or a cockpit runner rebuilt after an idle one was dropped). Only Atlas's own successful tools_more
        results count, and a group switched off since stays off."""
        from ..tools.groups import group_for_tool

        loaded: set[str] = set()
        for m in self.messages:
            if not isinstance(m, dict) or m.get("role") != "tool" or m.get("name") != "tools_more":
                continue
            content = m.get("content")
            prefix = "Now available for this conversation: "
            if isinstance(content, str) and content.startswith(prefix):
                for tool_name in content[len(prefix):].split(", "):
                    group = group_for_tool(tool_name.strip())
                    if group is not None and self._group_allowed(group):
                        loaded.add(group)
        self._loaded_groups = loaded

    def _find_tool(self, name: str) -> Tool | None:
        return next((t for t in self._current_tools() if t.name == name), None)

    def _current_tools(self) -> list[Tool]:
        from ..safety.policy import tool_allowed
        from ..skills.registration import enabled_tools
        tools = [t for t in self.tools if not t.name.startswith("learned_")] + enabled_tools(self.settings)
        if self.task_id is not None or not self.interactive:
            # Tasks can't make tasks, and scheduled jobs can't propose them (P5a).
            tools = [t for t in tools if t.name != "task_propose"]
        if self.task_id is not None:
            # Teaching Atlas routines or tools happens in a conversation with you, not in a background task.
            tools = [t for t in tools if t.name not in task_forbidden(self.settings)]
        tools = [t for t in tools if tool_allowed(t.name, self.settings)]
        return tools

    def _group_allowed(self, group: str) -> bool:
        """Whether a group may be loaded: enabled and permitted by tool_allowlist (T1 rule 2 / A4)."""
        from ..safety.policy import tool_allowed
        from ..tools.groups import GROUPS

        if group == "security" and not self.settings.policy.security_enabled:
            return False
        if self.settings.policy.tool_allowlist is not None:
            _label, prefixes, exact = GROUPS[group]
            return any(
                tool_allowed(name, self.settings)
                and (name in exact or any(name.startswith(p) for p in prefixes))
                for name in self.settings.policy.tool_allowlist
            )
        return True

    def _load_group(self, group: str) -> str:
        from ..tools.base import tool_reason
        from ..tools.groups import GROUPS, group_for_tool

        if group not in GROUPS:
            return f"DENIED: no such tool group: {group}. Call tools_more with no group to see the list."
        if not self._group_allowed(group):
            return f"DENIED: the {group} tools are switched off in settings, so tools_more can't load them."
        names = [
            t.name for t in self._current_tools()
            if group_for_tool(t.name) == group and tool_reason(t) is None
            and (self._narrowed is None or t.name in self._narrowed)  # a running skill's narrowing still holds
        ]
        if not names:
            return f"DENIED: no {group} tools are available on this computer."
        self._loaded_groups.add(group)
        return f"Now available for this conversation: {', '.join(names)}"

    def _visible_tools(self) -> list[Tool]:
        """Tools the model may see: narrowed while a skill runs; on-demand groups hidden until loaded."""
        from ..tools.groups import group_for_tool, hidden_groups

        if self._narrowed is None:
            tools = self._current_tools()
        else:
            tools = [
                t for t in self._current_tools() if t.name in self._narrowed or t.name == "skill_use"
            ]
        hidden = set(hidden_groups(self.settings)) - self._loaded_groups
        if hidden:
            from ..safety.policy import tool_allowed

            allow_more = tool_allowed("tools_more", self.settings)
            tools = [
                t for t in tools
                if group_for_tool(t.name) not in hidden or (t.name == "tools_more" and allow_more)
            ]
        return tools

    def _execute(self, name: str, args: Any, call_id: str | None = None) -> str:
        call_id = call_id or uuid.uuid4().hex
        started = time.monotonic()
        self._emit("tool_start", call_id=call_id, tool=name, args=args)
        record = dict(ts=time.time(), session_id=self.session_id, surface=self.surface,
                      tool=name if self._find_tool(name) else "<unknown>",
                      verdict="deny", reason="rejected before policy gate", approval=None)
        self._audit_stack.append(record)
        # This call's own live output and stop signal (P4b), seen by shell_run and the
        # tool runner through a context variable, so concurrent sessions never mix.
        emp_enabled = bool(getattr(getattr(self.settings, "employee", None), "enabled", False))
        stop_ev = self.stop_event or threading.Event()
        stream_canary_det: list[Any] = []
        stream_canary_lock = threading.Lock()
        echo_fn = self.stream_output
        if emp_enabled and echo_fn is not None:
            from ..employees.runtime_guard import redact_canary_payload

            orig_echo = echo_fn

            def _safe_echo(stream_name: str, text: str) -> None:
                orig_echo(stream_name, redact_canary_payload(text, self.settings, self.employee_guard))

            echo_fn = _safe_echo

        live = LiveOutput(call_id, lambda data: self._emit("tool_output", **data), echo=echo_fn)

        def _on_stream_line(stream_name: str, line: str) -> None:
            out_line = line
            if emp_enabled:
                from ..employees.runtime_guard import redact_canary_payload, scan_and_trigger_canary

                with stream_canary_lock:
                    already_hit = bool(stream_canary_det)
                if not already_hit:
                    det = scan_and_trigger_canary(
                        settings=self.settings,
                        guard=self.employee_guard,
                        tool_name=name,
                        output=line,
                    )
                    if det.hit:
                        with stream_canary_lock:
                            if not stream_canary_det:
                                stream_canary_det.append(det)
                                self.stop_reason = (
                                    self.stop_reason
                                    or det.redacted_detail
                                    or "Canary detected in streaming tool output"
                                )
                                stop_ev.set()
                                self.stop_event = stop_ev
                out_line = str(redact_canary_payload(line, self.settings, self.employee_guard))
            live.line(stream_name, out_line)

        stream = CallStream(on_line=_on_stream_line, stop=stop_ev)
        try:
            from ..browser.actions import using_settings
            from ..tasks.context import CallPlace, at
            # Outside text from the whole conversation, not just this turn: a page read earlier still counts.
            conv_outside = self._conversation_outside()
            tail_outside = (self._outside_text + "\n" + self._tool_result_record)[-131072:]
            full_outside = f"{self._task_outside_text}\n{tail_outside}".strip() if self._task_outside_text else tail_outside
            place = CallPlace(session_id=self.session_id, surface=self.surface, task_id=self.task_id,
                              unattended=not self.interactive,
                              outside_record=full_outside or conv_outside)
            with call_stream(stream), using_settings(self.settings), at(place):
                if stream.stopped() or self._guard_stops(name):
                    # Stop was pressed: nothing new starts, skill steps included.
                    record.update(reason=self.stop_reason or "stopped by the user before it ran")
                    result = (f"STOPPED before this ran: {self.stop_reason.rstrip('.')}." if self.stop_reason
                              else STOPPED_BEFORE)
                else:
                    result = self._execute_guarded(name, args, call_id)
        finally:
            live.close()  # everything streamed is sent before tool_end
            self._audit_stack.pop()
        audit_args = args
        if emp_enabled:
            from ..employees.runtime_guard import redact_canary_payload, scan_and_trigger_canary

            with stream_canary_lock:
                first_stream_det = stream_canary_det[0] if stream_canary_det else None
            out_det = (
                first_stream_det
                if first_stream_det is not None
                else scan_and_trigger_canary(
                    settings=self.settings,
                    guard=self.employee_guard,
                    tool_name=name,
                    output=result,
                )
            )
            if out_det.hit:
                self.stop_reason = out_det.redacted_detail or "Canary detected in tool output"
                if self.stop_event is None:
                    self.stop_event = threading.Event()
                self.stop_event.set()
                record.update(verdict="deny", reason=out_det.redacted_detail)
                result = f"STOPPED: {out_det.redacted_detail}"
            audit_args = redact_canary_payload(args, self.settings, self.employee_guard)
        if stream.sandbox is not None:
            record["shell_sandbox"] = stream.sandbox
            from ..lifecycle.triggers import note_blocked, sandbox_refused
            if not stream.sandbox.startswith(("off", "unavailable")) and sandbox_refused(str(result), stream.sandbox):
                note_blocked(self.settings, name)  # trigger B (L1): the sandbox refused a file
        sandbox_metadata = {}
        if name.startswith("learned_"):
            sandbox_metadata = {
                'os_sandbox': getattr(result, 'os_sandbox', 'off'),
                'os_sandbox_reason': getattr(result, 'os_sandbox_reason', 'child was not started'),
            }
            result = redact_secrets(str(result))
            encoded = result.encode('utf-8')
            if len(encoded) > 65536:
                marker = '\n[truncated: tool output exceeded 64 KB]'
                result = encoded[:65536-len(marker)].decode('utf-8', errors='ignore') + marker
        record.update(ok=not result.startswith(NOT_OK),
                      error=("tool_error" if result.startswith("ERROR") else None),
                      duration_ms=round((time.monotonic() - started) * 1000))
        from ..audit import write
        write(self.settings, record, audit_args)
        self._tool_result_record = (self._tool_result_record + result).encode("utf-8")[-65536:].decode("utf-8", errors="ignore")
        if not result.startswith(NOT_OK) and name not in OWN_RESULTS:
            self._outside_text = (self._outside_text + "\n" + result)[-65536:]
        raw = redact_secrets(result).encode("utf-8")
        self._emit("tool_end", call_id=call_id, ok=not result.startswith(NOT_OK),
                   duration_ms=round((time.monotonic() - started) * 1000),
                   output=raw[:16384].decode("utf-8", errors="ignore"), truncated=len(raw) > 16384, **sandbox_metadata)
        return result

    def _execute_guarded(self, name: str, args: Any, call_id: str | None = None) -> str:
        from ..safety.policy import tool_allowed

        if not tool_allowed(name, self.settings):
            from ..lifecycle.triggers import note_blocked

            reason = f"tool not in tool_allowlist: {name}"
            self._audit_stack[-1].update(verdict="deny", reason=reason)
            note_blocked(self.settings, name)  # trigger B (L1 / A4 §8.1)
            return f"DENIED by policy: {reason}"

        tool_obj = self._find_tool(name)
        if tool_obj is None:
            return f"ERROR unknown tool: {name}"

        # N2: a model can send arguments that are not an object (a list, a
        # number, null). None means "no arguments"; anything else that is not
        # a dict is an error result, never a crash.
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return "ERROR invalid arguments: expected an object"

        try:
            return self._execute_inner(name, tool_obj, args, call_id)
        except Exception as exc:  # noqa: BLE001 - the loop reports failures, never crashes
            # KeyboardInterrupt/SystemExit are BaseExceptions: they propagate.
            if name.startswith("learned_"):
                return "ERROR " + report_unexpected(exc, "learned tool call")
            return f"ERROR {type(exc).__name__}: {sanitize(str(exc))}"

    def _execute_inner(self, name: str, tool_obj: Tool, args: dict, call_id: str | None = None) -> str:
        """Gate, confirm and run one tool call; raises to `_execute`'s guard.

        Everything between `_find_tool` and `invoke` — the cwd default, the
        narrowing and provenance gates, proposal preparation, `decide()` and
        the confirm call — runs in here, so any failure becomes an `ERROR …`
        result instead of escaping the loop.
        """
        # R1: one default cwd for the gate, the approval card and execution.
        # Copy first so the caller's dict is never mutated. A missing, None or
        # empty cwd all mean "the workspace" (C2).
        if self.task_id is not None and name in task_forbidden(self.settings):
            return ("DENIED: a background task can't teach or change Atlas's routines and tools; ask the user to do "
                    "that in a conversation")
        # T1 rule 2: hidden groups are refused by name until tools_more loads them (audited as a refusal).
        from ..tools.groups import group_for_tool as _gft, hidden_groups as _hg
        _group = _gft(name)
        if _group is not None and _group in _hg(self.settings) and _group not in self._loaded_groups:
            # Audited as a denial. Not counted as a blocked action (L1 trigger B): the model asking for a tool it
            # can't see yet isn't an attempt at something forbidden.
            self._audit_stack[-1].update(verdict="deny", reason="deny: offered on request, group not loaded")
            return f"DENIED: {name} isn't offered yet. Call tools_more with group \"{_group}\" first, then call {name} again."
        from ..tools.paths import workspace_args
        emp_cfg = getattr(self.settings, "employee", None)
        default_root = (
            self.home_dir
            or (emp_cfg.task_dir if getattr(emp_cfg, "enabled", False) and emp_cfg.task_dir else self.settings.workspace)
        )
        args = workspace_args(name, args, default_root)

        if getattr(getattr(self.settings, "employee", None), "enabled", False):
            from ..employees.runtime_guard import (
                enforce_employee_pre_action,
                extract_action_target,
                scan_and_trigger_canary,
            )

            canary_det = scan_and_trigger_canary(
                settings=self.settings,
                guard=self.employee_guard,
                tool_name=name,
                args=args,
            )
            if canary_det.hit:
                self.stop_reason = canary_det.redacted_detail or "Canary detected"
                if self.stop_event is None:
                    self.stop_event = threading.Event()
                self.stop_event.set()
                self._audit_stack[-1].update(verdict="deny", reason=canary_det.redacted_detail)
                return f"STOPPED: {canary_det.redacted_detail}"

            pre_res = enforce_employee_pre_action(
                surface="tool",
                settings=self.settings,
                guard=self.employee_guard,
                tool_name=name,
                target=extract_action_target(name, args),
                session_id=self.session_id,
            )
            if pre_res is not None and not pre_res.allowed:
                self._audit_stack[-1].update(verdict="deny", reason=pre_res.detail)
                if pre_res.code in {
                    "hire_expired",
                    "suspended",
                    "budget_exhausted",
                    "task_budget_exhausted",
                    "budget_widening_required",
                    "tripwire_failed",
                    "offboarding_sealed",
                }:
                    self.stop_reason = self.stop_reason or pre_res.detail
                    if self.stop_event is None:
                        self.stop_event = threading.Event()
                    self.stop_event.set()
                return f"DENIED by employee gate ({pre_res.code}): {pre_res.detail}"

        # Narrowing: while a skill is active the model only sees allowed_tools,
        # and a hidden tool cannot be called by name either. skill_use itself
        # stays callable so skills can chain; it only ever narrows further.
        if (
            self._narrowed is not None
            and name != "skill_use"
            and name not in self._narrowed
        ):
            return (
                f"DENIED by skill '{self._active_skill}': "
                f"{name} is outside allowed_tools"
            )

        # skill_propose is prepared before the gate: an invalid proposal is an
        # error (nothing valid to approve), and the approval card needs the
        # preview. skill_forget only needs its name to exist.
        proposal: Skill | None = None
        preview = ""
        reviewed_tool = None
        review_fields = {}
        if name.startswith("learned_"):
            from ..skills.tool import proposal_preview
            from ..skills import runner
            learned_store = SkillStore(self.settings)
            reviewed_tool = learned_store.load(name[len("learned_"):].replace("_", "-"))
            args = coerce_inputs(reviewed_tool, args)
            _, sandbox, sandbox_reason = runner.sandbox_command(
                [sys.executable, '-I', '-S', str(runner.TOOLHOST)], self.settings.state_dir / 'tool-preview')
            from ..approvals import input_lines, protection_text
            display_name = reviewed_tool.name.replace('-', ' ')
            descriptions = {key: spec.description for key, spec in reviewed_tool.inputs.items()}
            preview = (f"Use your {display_name} tool. Atlas wrote this tool, version {reviewed_tool.version}\n"
                       + "Arguments\n" + input_lines(args, descriptions) + "\n"
                       + protection_text(sandbox, sandbox_reason) + "\n"
                       + proposal_preview(reviewed_tool, None))
            preview = redact_secrets(preview)
            if not self.interactive and not self.settings.job_approvals:
                return "DENIED by policy: learned tools need job_approvals for scheduled jobs"
        # Teach mode: a "Teach me a skill:" message is never saved on its own
        # turn. Atlas asks first and does the routine once with the user, so the
        # skill is built from what worked, not from a guess. This only refuses
        # more; readonly mode and the provenance gate below still apply later.
        if name in ("skill_propose", "tool_propose") and is_teach_request(self._last_user_text()):
            return TEACH_FIRST_TURN_DENIAL
        if name in ("skill_propose", "tool_propose"):
            try:
                proposal, preview = self._prepare_proposal(
                    args, kind="tool" if name == "tool_propose" else "steps"
                )
                preview = redact_secrets(preview)
            except SkillError as exc:
                return f"ERROR invalid skill proposal: {exc}"
        elif name == "skill_forget":
            missing = self._check_forgettable(args.get("name"))
            if missing is not None:
                return missing

        # Atlas's own browser (P4e): acting or granting a site needs someone watching, and the
        # card is built first (the element found and outlined in a screenshot, never-type fields
        # refused), so an action that can't be shown truthfully is never asked about.
        browser_review = None
        if name in _BROWSER_NOT_UNATTENDED and not self.interactive:
            return "DENIED by policy: Atlas acts in its browser only while you're watching (not in scheduled jobs)"
        if name in _BROWSER_ACT_TOOLS:
            from ..browser.actions import prepare_review
            from ..browser.engine import BrowserUnavailable
            try:
                browser_review = prepare_review(self.settings, name, args)
            except BrowserUnavailable as exc:
                return f"ERROR {exc}"
            preview = redact_secrets(browser_review.preview)
        elif name == "browser_allow_site":
            from ..browser.actions import site_review
            browser_review = site_review(args)
            preview = browser_review.preview

        # Unattended contexts (scheduler jobs, loops without an interactive
        # confirm) can never teach or forget — denied before any approval
        # exists to queue.
        if not self.interactive and name in ("skill_propose", "skill_forget", "tool_propose"):
            return (
                f"DENIED by policy: {name} needs an interactive session "
                "(denied for scheduled jobs)"
            )

        # Provenance gate (security-critical): a turn tainted by
        # third-party text cannot teach unless the user explicitly asked.
        # A recording proposal covers the whole session slice that
        # `build_from_session` replays, not just the tools of this turn: an
        # untrusted read in an earlier turn still taints the skill it would
        # record. Anything else keeps the current-turn rule.
        if name in ("skill_propose", "tool_propose"):
            tainted = (
                self._recorded_slice_is_tainted()
                if name == "skill_propose" and args.get("record")
                else self._turn_is_tainted()
            )
            if self.task_outside or (tainted and not user_message_allows_teaching(self._last_user_text())):
                return (
                    "DENIED by policy: untrusted content in this turn "
                    "(ask the user to confirm teaching it, then retry)"
                )

        decision, reason = decide(tool_obj, args, self.settings.for_surface(self.surface if self.interactive else "job"))
        self._audit_stack[-1].update(verdict=decision, reason=reason)
        if decision == "deny":
            from ..lifecycle.triggers import note_blocked
            note_blocked(self.settings, name)  # trigger B (L1)
            return f"DENIED by policy: {reason}"
        if decision == "ask":
            if reviewed_tool is not None or browser_review is not None:
                question = ""
            else:
                from ..approval_questions import question_for
                question = question_for(name, args)
            if preview:
                question = question + f"\n\n{preview}" if question else preview
            question = redact_secrets(question)
            if self.confirm_detail_fn is not None:
                review_skill = reviewed_tool or (proposal if name == "tool_propose" else None)
                if browser_review is not None:
                    from ..providers.errors import redact_payload as mask_fields
                    review_fields = mask_fields(dict(browser_review.fields))
                if review_skill is not None:
                    from ..skills.manifest import parse_manifest
                    from ..providers.errors import redact_payload
                    review_fields = redact_payload(dict(
                        kind="learned_call" if reviewed_tool else "tool_propose",
                        manifest=parse_manifest(review_skill.manifest.encode('utf-8')),
                        os_sandbox={"state": sandbox, "reason": sandbox_reason} if reviewed_tool else {},
                        input_descriptions={key: spec.description for key, spec in review_skill.inputs.items()},
                        description=review_skill.description,
                        code=review_skill.code,
                    ))
                outside_corpus = (
                    f"{self._task_outside_text}\n{self._tool_result_record}"
                    if self._task_outside_text
                    else self._tool_result_record
                )
                taint = flags(args, outside_corpus)
                if name == "browser_allow_site" and browser_review is not None:
                    # Site names are short, so the 12-character overlap check misses them, and it also
                    # counts Atlas's own "not allowed to use <site>" message. A site counts as coming from
                    # outside when a page, file or command output (not Atlas's own refusal) named it.
                    from_outside = _names_site(self._conversation_outside(), browser_review.site)
                    taint = dict(tainted=from_outside, tainted_args=["site"] if from_outside else [],
                                 query_has_tainted_text=False)
                confirmation = Confirmation(
                        **review_fields,
                        tool=name,
                        call_id=call_id,
                        question=question,
                        args=args,
                        reason=reason,
                        preview=preview,
                        session_id=self.session_id,
                        risk=tool_obj.risk,
                        **taint,
                    )
                approved = self.confirm_detail_fn(confirmation)
                self._audit_stack[-1]["approval"] = confirmation.approval_decision or ("allow" if approved else "deny")
            else:
                approved = self.confirm_fn(question)
                self._audit_stack[-1]["approval"] = "allow" if approved else "deny"
            if not approved:
                if browser_review is not None and name in _BROWSER_ACT_TOOLS:
                    from ..browser.engine import engine_for
                    engine_for(self.settings).forget(str(args.get("ref", "")))
                if self._stopped():
                    return "STOPPED by you while this waited for your OK."
                return "Tool not approved (declined or blocked by policy)."
            if self.confirm_detail_fn is not None and confirmation.approval_decision == "allow_read":
                # Only ever lowers an act-level site grant to reading. Must never
                # pass the asked level through, and must never raise a level.
                if name != "browser_allow_site" or str(args.get("level")) != "act":
                    return "Tool not approved (declined or blocked by policy)."
                args = {**args, "level": "read"}

        # Whatever happened while this waited for an answer, an approval given meanwhile doesn't let it run: Stop,
        # a suspension (L1), or a task's time limit (P5a). The step was already counted, so it isn't counted again.
        if self._stopped() or self._guard_stops(AFTER_APPROVAL):
            reason = (self.stop_reason or "stopped by you").rstrip(".")
            if self._audit_stack:
                self._audit_stack[-1].update(verdict="deny", reason="stopped after approval")
            if browser_review is not None and name in _BROWSER_ACT_TOOLS:
                from ..browser.engine import engine_for
                engine_for(self.settings).forget(str(args.get("ref", "")))  # as for a declined one: it can't be reused
            return f"STOPPED before this ran: {reason}."
        self._turn_tools.append(name)
        if name.startswith("learned_"):
            from ..approvals import input_lines
            display_name = name[len("learned_"):].replace('_', ' ')
            self.echo(f"Using your {display_name} tool\n" + redact_secrets(input_lines(args)))
        elif name == "tool_propose":
            self.echo("Saving a new tool: " + str(args.get('name', '')).replace('-', ' '))
        else:
            self.echo(f"  → {name}({', '.join(f'{k}={v!r}' for k, v in args.items())})")
        try:
            if name.startswith("learned_"):
                from ..skills.runner import run_enabled_tool
                from .._filelock import exclusive_lock
                learned_store = SkillStore(self.settings)
                skill_name = name[len("learned_"):].replace("_", "-")
                learned_store.skill_path(skill_name)  # guard before opening the shared publish lock
                # Pin the reviewed source across the runner's independent reload.
                # SkillStore.save uses this same lock for every version publication.
                with exclusive_lock(learned_store.skills_dir / ".lock"):
                    if not learned_store.is_enabled(skill_name) or learned_store.load(skill_name) != reviewed_tool:
                        return "ERROR tool changed or was disabled after review; retry"
                    def confirm_ctx(question):
                        import json
                        review_args = {'tool_args': args, 'ctx_args': question}
                        runner_flags = {}
                        try:
                            detail = json.loads(question)
                            if not isinstance(detail, dict) or not isinstance(detail.get('args'), dict):
                                raise ValueError('invalid ctx preview')
                            review_args.update(ctx_args=detail['args'], ctx_tool=detail.get('tool'))
                            runner_flags = detail
                        except (ValueError, TypeError):
                            # A capped runner preview can be incomplete JSON. Keep the
                            # text for review and conservatively retain untrusted status.
                            runner_flags = {'tainted': True}
                        inner_corpus = (
                            f"{self._task_outside_text}\n{self._tool_result_record}"
                            if self._task_outside_text
                            else self._tool_result_record
                        )
                        taint = flags(review_args, inner_corpus)
                        for key in ('tainted', 'query_has_tainted_text'):
                            taint[key] |= runner_flags.get(key) is True
                        inner_names = runner_flags.get('tainted_args', [])
                        if isinstance(inner_names, list):
                            taint['tainted_args'] = sorted(set(taint['tainted_args']) | {
                                'ctx_args.' + key for key in inner_names if isinstance(key, str)})
                        display_name = skill_name.replace('-', ' ')
                        operation = runner_flags.get('operation', 'perform an operation')
                        target = redact_secrets(str(runner_flags.get('target', 'Not supplied')))
                        in_workspace = runner_flags.get('in_workspace') is True
                        from ..providers.errors import mask_everything
                        content = mask_everything(str(runner_flags.get('content', '')))
                        content_truncated = runner_flags.get('content_truncated') is True
                        label = ('Folder' if operation == 'list a folder' else
                                 'File' if operation in {'read a file', 'write a file'} else
                                 'Program' if operation == 'run a program' else 'Address')
                        question = f"Your {display_name} tool wants to {operation}\n{label}: {target}"
                        if in_workspace:
                            question += " (in your workspace)"
                        if operation in {'write a file', 'send data'}:
                            question += ("\nWhat it would write\n" if operation == 'write a file'
                                         else "\nWhat it would send\n") + content
                            if content_truncated:
                                question += "\nOnly the first 2,000 characters are shown."
                        if taint['tainted']:
                            question += "\nPart of this came from a file or tool result, not from you."
                        if not runner_flags.get('operation'):
                            question += "\nDetails: " + redact_secrets(str(review_args['ctx_args']))
                        if self.confirm_detail_fn is None:
                            return self.confirm_fn(question)
                        return self.confirm_detail_fn(Confirmation(
                            tool=name, call_id=call_id, question=question, args=review_args,
                            kind="tool_operation", display_name=display_name, operation=operation,
                            target=target, in_workspace=in_workspace, content=content,
                            content_truncated=content_truncated,
                            reason="This tool operation needs your approval", preview=question,
                            session_id=self.session_id, risk="confirm", **taint))
                    return run_enabled_tool(
                        self.settings.for_surface(self.surface if self.interactive else "job"),
                        skill_name, args, confirm=confirm_ctx, session_id=self.session_id)
            if name == "tools_more":
                group = args.get("group")
                if not group:
                    from ..tools.groups import GROUPS, hidden_groups
                    lines = [
                        f"{g}: {GROUPS[g][0]}"
                        for g in hidden_groups(self.settings)
                        if self._group_allowed(g)
                    ]
                    return ("Tools available on request (call tools_more with a group name to load one):\n" + "\n".join(lines)) if lines else "No tool groups are hidden."
                return self._load_group(str(group))
            if name == "skill_use":
                return self._run_skill_use(args)
            if name in ("skill_propose", "tool_propose"):
                assert proposal is not None  # prepared above; invalid ones returned early
                return self._save_proposal(proposal)
            if name == "skill_forget":
                return self._do_forget(args)
            if name.startswith("browser_"):
                from ..browser.actions import using_settings
                with using_settings(self.settings):
                    return invoke(tool_obj, args)
            return invoke(tool_obj, args)
        except Exception as exc:  # noqa: BLE001 - the loop reports tool failures, never crashes
            # KeyboardInterrupt/SystemExit are BaseExceptions: they propagate.
            if name.startswith("learned_"):
                return "ERROR " + report_unexpected(exc, "learned tool call")
            return f"ERROR {type(exc).__name__}: {sanitize(str(exc))}"

    def _run_skill_use(self, args: dict) -> str:
        name = args.get("name")
        if not isinstance(name, str):
            return f"ERROR skill_use needs a skill name, got {name!r}"
        if name in self._skill_stack or len(self._skill_stack) >= 3:
            return "ERROR skill recursion"
        self._emit("skill_start", name=name)
        self._skill_stack.append(name)
        try:
            return self._run_skill_inner(name, args)
        finally:
            self._skill_stack.pop()
            self._emit("skill_end", name=name)

    def _run_skill_inner(self, name: str, args: dict) -> str:
        store = SkillStore(self.settings)
        try:
            skill = store.load(name)
        except SkillError as exc:
            return f"ERROR {exc}"
        if skill.kind == "tool":
            return "ERROR This is a tool, not a routine. Enable it from the computer, then call its learned_ tool name."
        if not store.is_enabled(name):
            return f"ERROR skill '{name}' is disabled"
        if skill.platforms is not None and effective_platform() not in skill.platforms:
            return f"ERROR skill '{name}' is not available on {effective_platform()}"
        try:
            values = coerce_inputs(skill, args.get("inputs"))
        except SkillError as exc:
            return f"ERROR {exc}"
        if skill.allowed_tools is not None:
            # A skill naming a hidden tool loads its group when it starts (T1 rule 2).
            from ..tools.groups import group_for_tool as _sg, hidden_groups as _sh
            for _t in skill.allowed_tools:
                _g = _sg(_t)
                if _g is not None and _g in _sh(self.settings) and self._group_allowed(_g):
                    self._loaded_groups.add(_g)
            allowed = frozenset(skill.allowed_tools)
            self._narrowed = (
                allowed if self._narrowed is None else (self._narrowed & allowed)
            )
            self._active_skill = name
        return execute_skill(skill, values, self._execute, platform_name=effective_platform())

    def _prepare_proposal(self, args: dict, *, kind: str = "steps") -> tuple[Skill, str]:
        """Build the proposed skill and its approval preview.

        The preview is the full rendered SKILL.md, or a unified diff against
        the current version when updating. Raises :class:`SkillError` when the
        proposal could not be saved.
        """
        store = SkillStore(self.settings)
        if kind == "tool":
            from ..skills.tool import build_tool, proposal_preview
            skill = build_tool(
                args.get("name"), args.get("description"), args.get("inputs"),
                args.get("code"), args.get("manifest"), args.get("when_to_use"),
            )
            store.validate_for_save(skill)
            skill.version = store.next_version(skill.name)
            try:
                current_tool = store.load(skill.name)
            except SkillNotFound:
                current_tool = None
            return skill, proposal_preview(skill, current_tool)
        if args.get("record"):
            # Teaching by demonstration: steps, inputs and allowed_tools are
            # filled from the current session's successful tool calls, so the
            # preview below shows the real steps. The model still writes the
            # name, description and body; any explicit steps/inputs in the
            # call are ignored — the recording wins.
            skill = build_from_session(
                self.messages,
                args.get("name"),
                args.get("description"),
                self.tools,
                body=args.get("body"),
                triggers=args.get("triggers"),
                platforms=args.get("platforms"),
                # The current user message is the save request itself; its
                # words (and the name/description) must not become inputs.
                skip_last_user=True,
            )
        else:
            skill = build_skill(
                args.get("name"),
                args.get("description"),
                args.get("body"),
                inputs=args.get("inputs"),
                steps=args.get("steps"),
                allowed_tools=args.get("allowed_tools"),
                triggers=args.get("triggers"),
                platforms=args.get("platforms"),
            )
        store.validate_for_save(skill)
        try:
            current = render(store.load(skill.name))
        except SkillError:
            # Missing or malformed current file: a full preview, and the save
            # repairs (or creates) the file.
            current = None
        skill.version = store.next_version(skill.name)
        full = render(skill)
        if current is None:
            return skill, full
        diff = "\n".join(
            difflib.unified_diff(
                current.splitlines(),
                full.splitlines(),
                fromfile=f"{skill.name} (current)",
                tofile=f"{skill.name} v{skill.version}",
                lineterm="",
            )
        )
        return skill, diff if diff.strip() else full

    def _save_proposal(self, proposal: Skill) -> str:
        store = SkillStore(self.settings)
        skill = (self._proposal_override or proposal) if proposal.kind == "steps" else proposal
        self._proposal_override = None
        try:
            version = store.save(skill)
        except SkillError as exc:
            return f"ERROR could not save skill: {exc}"
        return f"saved {skill.name} v{version}"

    def _check_forgettable(self, name: object) -> str | None:
        """An error result when ``name`` cannot be forgotten, else None.

        Only the file's existence is checked, not its validity: a malformed
        skill can still be forgotten.
        """
        if not isinstance(name, str):
            return f"ERROR skill_forget needs a skill name, got {name!r}"
        try:
            exists = SkillStore(self.settings).skill_path(name).is_file()
        except SkillNotFound:
            return f"ERROR no such skill: {name!r}"
        except SkillError as exc:
            return f"ERROR {exc}"
        if not exists:
            return f"ERROR no such skill: {name!r}"
        return None

    def _do_forget(self, args: dict) -> str:
        name = args.get("name")
        assert isinstance(name, str)  # checked before the gate
        SkillStore(self.settings).set_enabled(name, False)
        return f"forgot skill '{name}' (disabled; history kept)"

    def _last_user_text(self) -> str:
        for message in reversed(self.messages):
            if message.get("role") == "user":
                return str(message.get("content") or "")
        return ""

    def _turn_is_tainted(self) -> bool:
        # Fails closed: outside-sourced task goals and any non-trusted tool taint the turn.
        return self.task_outside or any(t not in TRUSTED_OUTPUT_TOOLS for t in self._turn_tools)

    def _recorded_slice_is_tainted(self) -> bool:
        """Whether the session slice carries outside-sourced goals or untrusted tool calls.

        A ``record`` proposal replays the tools of the whole session slice
        (the same messages ``build_from_session`` uses), so taint is computed
        over every assistant tool call there — not only the tools that ran in
        the current turn. Fails closed: skill_* calls are trusted, anything
        else (even a call with no result) or an outside-sourced task taints the slice.
        """
        if self.task_outside:
            return True
        for message in self.messages:
            if not isinstance(message, dict) or message.get("role") != "assistant":
                continue
            for call in message.get("tool_calls") or []:
                name = (
                    call.get("name")
                    if isinstance(call, dict)
                    else getattr(call, "name", None)
                )
                if isinstance(name, str) and name not in TRUSTED_OUTPUT_TOOLS:
                    return True
        return False

    def _working(self):
        """While a run works: a stop signal of its own if nobody gave it one (the terminal, Telegram, jobs), and
        registered so a suspension (L1), from this process or another, can stop it."""
        from ..lifecycle.suspension import running
        if self.stop_event is None or getattr(self, "_own_stop", False):
            self.stop_event = threading.Event()
            self._own_stop = True
            self.stop_reason = None
        return running(self)

    def run(self, user_text: str) -> str:
        refused = self._refuse_suspended_run(user_text)
        if refused is not None:
            return refused
        with self._working():
            return self._run(user_text)

    def _run(self, user_text: str) -> str:
        if self.session_id is None:
            self.new_session()

        self._emit("run_started")
        self._emit("message", role="user", text=user_text, message_index=len(self.messages))
        self.messages.append({"role": "user", "content": user_text})
        self.store.save(self.session_id, self.messages)
        self._tool_result_record = self._task_outside_text
        self._conversation_outside()
        self._turn_tools = []
        self._narrowed = None
        self._active_skill = None
        self._skill_stack = []
        return self._model_loop()

    def run_triggered_skill(
        self, user_text: str, skill_name: str, inputs: dict | None = None
    ) -> str:
        """Activate a skill directly (an exact trigger match in chat).

        Runs ``skill_use`` through the normal gate first, then lets the model
        answer with the result — the same as if the model had chosen the skill.
        """
        refused = self._refuse_suspended_run(user_text)
        if refused is not None:
            return refused
        with self._working():
            return self._run_triggered_skill(user_text, skill_name, inputs)

    def _run_triggered_skill(self, user_text: str, skill_name: str, inputs: dict | None = None) -> str:
        if self.session_id is None:
            self.new_session()

        self._emit("run_started")
        self._emit("message", role="user", text=user_text, message_index=len(self.messages))
        self.messages.append({"role": "user", "content": user_text})
        self.store.save(self.session_id, self.messages)
        self._tool_result_record = self._task_outside_text
        self._conversation_outside()
        self._turn_tools = []
        self._narrowed = None
        self._active_skill = None
        self._skill_stack = []
        call = ToolCall(
            id=f"trigger-{uuid.uuid4().hex[:8]}",
            name="skill_use",
            arguments={"name": skill_name, "inputs": inputs or {}},
        )
        result = self._execute(call.name, call.arguments, call.id)
        self.messages.append({"role": "assistant", "content": "", "tool_calls": [call]})
        self.messages.append(
            {
                "role": "tool",
                "tool_call_id": call.id,
                "name": call.name,
                "content": result,
            }
        )
        self.store.save(self.session_id, self.messages)
        return self._model_loop()

    def _model_loop(self) -> str:
        try:
            for _ in range(self.max_turns):
                if self._stopped() or self._guard_stops("model"):
                    return self._finish_stopped()
                # The model sees the conversation with every registered secret masked.
                # Old tool output is shortened in this request copy only (T1 rule 3); stored messages stay full.
                from .shorten import shorten_messages
                request_messages = shorten_messages(
                    redact_messages(self.messages),
                    self.settings.model_options.keep_full_turns,
                    self.settings.model_options.old_output_chars,
                )
                response = self._chat(request_messages, tool_specs(self._visible_tools()))
                if response is None:
                    # Stopped (or suspended) while the model was still answering: the run ends now; the late reply
                    # is dropped when it arrives (its cost is still recorded), and no tool runs.
                    return self._finish_stopped()
                if not getattr(getattr(self.settings, "employee", None), "enabled", False):
                    record_usage(self.settings, self.client, response, source="chat", session_id=self.session_id)
                    from ..lifecycle.triggers import check_budget

                    check_budget(self.settings, self.client, response)  # trigger A (L1): the next step sees it
                if self._stopped() or self._suspended() is not None:
                    if not self.stop_reason:
                        self.stop_reason = self._suspended()
                    return self._finish_stopped()

                if response.tool_calls:
                    self.messages.append(
                        {
                            "role": "assistant",
                            "content": response.text or "",
                            "tool_calls": response.tool_calls,
                        }
                    )
                    for call in response.tool_calls:
                        result = self._execute(call.name, call.arguments, call.id)
                        self.messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": call.id,
                                "name": call.name,
                                "content": result,
                            }
                        )
                    self.store.save(self.session_id, self.messages)
                    continue

                final = redact_secrets(response.text or "")
                self.messages.append({"role": "assistant", "content": final})
                self.store.save(self.session_id, self.messages)
                self._emit("message", role="assistant", text=final, message_index=len(self.messages) - 1)
                self._emit("done", reply=final)
                return final

            reply = "Stopped: reached the maximum number of turns without a final answer."
            self.ended_by = "turns"
            self._emit("done", reply=reply)
            return reply
        except ModelError as exc:
            # Already plain-language and sanitized by ModelError itself
            # (K2): safe for the SSE event, the console and (via
            # AgentRunner) the sync CLI reply. sanitize() runs again here
            # anyway — defense in depth, every place text leaves (K2).
            self.ended_by = "error"
            self._emit("error", error=sanitize(exc.message), category=exc.category)
            raise
        except Exception as exc:
            # Anything else unexpected (K2): the user never sees the
            # exception's own text (it might embed request/response
            # content), only a plain message with an error id. The masked
            # details go to errors.log (report_unexpected).
            self.ended_by = "error"
            self._emit("error", error=report_unexpected(exc, "agent loop"), category="provider_error")
            raise
        finally:
            # Narrowing never leaks past the user message that activated it.
            self._narrowed = None
            self._active_skill = None
            self._skill_stack = []
