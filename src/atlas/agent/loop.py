from __future__ import annotations

import time
from pathlib import Path
from typing import Callable

from ..approvals import Confirmation
from ..config import Settings
from ..providers.base import LLMClient
from ..safety import confirm as default_confirm
from ..safety import decide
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
        return invoke(tool_obj, args)

    def run(self, user_text: str) -> str:
        if self.session_id is None:
            self.new_session()

        self.messages.append({"role": "user", "content": user_text})

        for _ in range(self.max_turns):
            response = self.client.chat(self.messages, tool_specs(self.tools))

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
