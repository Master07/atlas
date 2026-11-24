from __future__ import annotations

import time
import uuid
from pathlib import Path
from typing import Callable

from ..approvals import Confirmation
from ..config import Settings
from ..platform.base import effective_platform
from ..providers.base import LLMClient, ToolCall
from ..safety import confirm as default_confirm
from ..safety import decide
from ..skills.model import SkillError
from ..skills.runtime import coerce_inputs, execute_skill
from ..skills.store import SkillStore
from ..tools.base import Tool, invoke, tool_specs
from .memory import append_note
from .prompts import build_system_prompt
from .session import SessionStore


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
    ) -> None:
        self.client = client
        self.settings = settings
        self.store = store
        self.tools = tools
        self.echo = echo
        self.confirm_fn = confirm_fn
        self.confirm_detail_fn = confirm_detail_fn
        self.max_turns = max_turns or settings.max_turns
        self.session_id: str | None = None
        self.messages: list[dict] = []
        self._ended = False
        # Tool narrowing while a skill is active: allowed_tools of the running
        # skill (intersected across nesting, so it can never widen). Cleared
        # when run() returns; None means the full set.
        self._narrowed: frozenset[str] | None = None
        self._active_skill: str | None = None

    def new_session(self) -> str:
        self.session_id = self.store.new()
        self.messages = [{"role": "system", "content": build_system_prompt(self.settings, self.tools)}]
        self._ended = False
        self.store.save(self.session_id, self.messages)
        return self.session_id

    def end_session(self) -> Path | None:
        """Append a short note about the last exchange to today's memory file (once)."""
        if self._ended or not self.settings.memory_autolog or self.session_id is None:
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
        self.messages = messages

    def _find_tool(self, name: str) -> Tool | None:
        return next((t for t in self.tools if t.name == name), None)

    def _visible_tools(self) -> list[Tool]:
        """Tools the model may see: the narrowed set while a skill is active."""
        if self._narrowed is None:
            return self.tools
        return [
            t for t in self.tools if t.name in self._narrowed or t.name == "skill_use"
        ]

    def _execute(self, name: str, args: dict) -> str:
        tool_obj = self._find_tool(name)
        if tool_obj is None:
            return f"ERROR unknown tool: {name}"

        # R1: one default cwd for the gate, the approval card and execution.
        # Copy first so the caller's dict is never mutated. A missing, None or
        # empty cwd all mean "the workspace" (C2).
        args = dict(args)
        if name == "shell_run" and not args.get("cwd"):
            args["cwd"] = str(self.settings.workspace)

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

        decision, reason = decide(tool_obj, args, self.settings)
        if decision == "deny":
            return f"DENIED by policy: {reason}"
        if decision == "ask":
            preview = ", ".join(f"{k}={v!r}" for k, v in args.items())
            question = f"Allow {name}({preview})? ({reason})"
            if self.confirm_detail_fn is not None:
                approved = self.confirm_detail_fn(
                    Confirmation(tool=name, question=question, args=args, reason=reason)
                )
            else:
                approved = self.confirm_fn(question)
            if not approved:
                return "Tool not approved (declined or blocked by policy)."

        self.echo(f"  → {name}({', '.join(f'{k}={v!r}' for k, v in args.items())})")
        if name == "skill_use":
            return self._run_skill_use(args)
        return invoke(tool_obj, args)

    def _run_skill_use(self, args: dict) -> str:
        name = args.get("name")
        if not isinstance(name, str):
            return f"ERROR skill_use needs a skill name, got {name!r}"
        store = SkillStore(self.settings)
        try:
            skill = store.load(name)
        except SkillError as exc:
            return f"ERROR {exc}"
        if not store.is_enabled(name):
            return f"ERROR skill '{name}' is disabled"
        if skill.platforms is not None and effective_platform() not in skill.platforms:
            return f"ERROR skill '{name}' is not available on {effective_platform()}"
        try:
            values = coerce_inputs(skill, args.get("inputs"))
        except SkillError as exc:
            return f"ERROR {exc}"
        if skill.allowed_tools is not None:
            allowed = frozenset(skill.allowed_tools)
            self._narrowed = (
                allowed if self._narrowed is None else (self._narrowed & allowed)
            )
            self._active_skill = name
        return execute_skill(skill, values, self._execute, platform_name=effective_platform())

    def run(self, user_text: str) -> str:
        if self.session_id is None:
            self.new_session()

        self.messages.append({"role": "user", "content": user_text})
        return self._model_loop()

    def run_triggered_skill(
        self, user_text: str, skill_name: str, inputs: dict | None = None
    ) -> str:
        """Activate a skill directly (an exact trigger match in chat).

        Runs ``skill_use`` through the normal gate first, then lets the model
        answer with the result — the same as if the model had chosen the skill.
        """
        if self.session_id is None:
            self.new_session()

        self.messages.append({"role": "user", "content": user_text})
        call = ToolCall(
            id=f"trigger-{uuid.uuid4().hex[:8]}",
            name="skill_use",
            arguments={"name": skill_name, "inputs": inputs or {}},
        )
        result = self._execute(call.name, call.arguments)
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
                response = self.client.chat(self.messages, tool_specs(self._visible_tools()))

                if response.tool_calls:
                    self.messages.append(
                        {
                            "role": "assistant",
                            "content": response.text or "",
                            "tool_calls": response.tool_calls,
                        }
                    )
                    for call in response.tool_calls:
                        result = self._execute(call.name, call.arguments)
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

                final = response.text or ""
                self.messages.append({"role": "assistant", "content": final})
                self.store.save(self.session_id, self.messages)
                return final

            return "Stopped: reached the maximum number of turns without a final answer."
        finally:
            # Narrowing never leaks past the user message that activated it.
            self._narrowed = None
            self._active_skill = None
