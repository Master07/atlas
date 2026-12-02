"""Build the exact first request of a conversation (T1 S1): system prompt + tool specs."""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from ..config import Settings
from ..tools.base import Tool, all_tools, tool_specs
from ..providers.base import ToolSpec
from .prompts import build_system_prompt, prompt_parts


@dataclass
class FirstRequest:
    system_prompt: str
    tool_specs: list[ToolSpec]
    parts: dict[str, int] = field(default_factory=dict)  # part name -> chars

    @property
    def tool_chars(self) -> int:
        # Counted the way the 2026-12-02 baseline was (KNOWN_LIMITS, "Cost and tokens"), so the two compare.
        return len(json.dumps(
            [{"name": t.name, "description": t.description, "parameters": t.parameters} for t in self.tool_specs]
        ))

    @property
    def total_chars(self) -> int:
        return len(self.system_prompt) + self.tool_chars

    @staticmethod
    def rough_tokens(chars: int) -> int:
        return round(chars / 4)


def initial_tools(settings: Settings, tools: list[Tool] | None = None) -> list[Tool]:
    """Tools offered at the start: on-demand groups hidden, `tools_more` always present."""
    from ..tools.groups import group_for_tool, hidden_groups

    chosen = tools if tools is not None else all_tools()
    hidden = set(hidden_groups(settings))
    out = [t for t in chosen if group_for_tool(t.name) not in hidden]
    return out


def build_first_request(settings: Settings, tools: list[Tool] | None = None) -> FirstRequest:
    visible = initial_tools(settings, tools)
    parts = {name: len(text) for name, text in prompt_parts(settings, visible).items()}
    return FirstRequest(
        system_prompt=build_system_prompt(settings, visible),
        tool_specs=tool_specs(visible),
        parts=parts,
    )
