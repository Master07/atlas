from __future__ import annotations
from ..providers.errors import sanitize

import shutil
from dataclasses import dataclass, field
from typing import Any, Callable, Literal

from ..platform import ALL_PLATFORMS, current
from ..providers.base import ToolSpec

Risk = Literal["safe", "confirm", "deny"]

_PLATFORM_LABEL = {"darwin": "macOS only", "win32": "Windows only", "linux": "Linux only"}


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]
    risk: Risk
    func: Callable[..., str]
    platforms: frozenset[str] = field(default_factory=lambda: ALL_PLATFORMS)
    requires: tuple[str, ...] = ()


_REGISTRY: dict[str, Tool] = {}


def tool(
    name: str,
    description: str,
    parameters: dict[str, Any],
    risk: Risk = "safe",
    platforms: frozenset[str] | None = None,
    requires: tuple[str, ...] = (),
) -> Callable[[Callable[..., str]], Callable[..., str]]:
    if name.startswith("learned_"):
        raise ValueError("learned_ is reserved for enabled level-3 tools")

    def deco(fn: Callable[..., str]) -> Callable[..., str]:
        _REGISTRY[name] = Tool(
            name,
            description,
            parameters,
            risk,
            fn,
            platforms if platforms is not None else frozenset(ALL_PLATFORMS),
            requires,
        )
        return fn

    return deco


def tool_reason(tool_obj: Tool) -> str | None:
    """Why this tool is unavailable on the current host, or None if it is available."""
    platform = current()
    if platform.name not in tool_obj.platforms:
        missing = sorted(tool_obj.platforms - {platform.name})
        return _PLATFORM_LABEL.get(missing[0], "unavailable") if missing else "unavailable"
    for binary in tool_obj.requires:
        if shutil.which(binary) is None:
            return f"missing binary: {binary}"
    return None


def all_tools(available_only: bool = True) -> list[Tool]:
    tools = list(_REGISTRY.values())
    if available_only:
        return [t for t in tools if tool_reason(t) is None]
    return tools


def get_tool(name: str) -> Tool | None:
    return _REGISTRY.get(name)


def tool_specs(tools: list[Tool] | None = None) -> list[ToolSpec]:
    chosen = tools if tools is not None else all_tools()
    return [ToolSpec(t.name, t.description, t.parameters) for t in chosen]


def invoke(tool_obj: Tool, args: dict[str, Any]) -> str:
    try:
        return tool_obj.func(**args)
    except TypeError as exc:
        return f"ERROR invalid arguments for {tool_obj.name}: {sanitize(str(exc))}"
    except Exception as exc:  # noqa: BLE001 - surfaced to the model so it can recover
        return f"ERROR {type(exc).__name__}: {sanitize(str(exc))}"
