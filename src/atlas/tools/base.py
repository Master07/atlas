from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Literal

from ..providers.base import ToolSpec

Risk = Literal["safe", "confirm", "deny"]


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]
    risk: Risk
    func: Callable[..., str]


_REGISTRY: dict[str, Tool] = {}


def tool(
    name: str,
    description: str,
    parameters: dict[str, Any],
    risk: Risk = "safe",
) -> Callable[[Callable[..., str]], Callable[..., str]]:
    def deco(fn: Callable[..., str]) -> Callable[..., str]:
        _REGISTRY[name] = Tool(name, description, parameters, risk, fn)
        return fn

    return deco


def all_tools() -> list[Tool]:
    return list(_REGISTRY.values())


def get_tool(name: str) -> Tool | None:
    return _REGISTRY.get(name)


def tool_specs(tools: list[Tool] | None = None) -> list[ToolSpec]:
    chosen = tools if tools is not None else all_tools()
    return [ToolSpec(t.name, t.description, t.parameters) for t in chosen]


def invoke(tool_obj: Tool, args: dict[str, Any]) -> str:
    try:
        return tool_obj.func(**args)
    except TypeError as exc:
        return f"ERROR invalid arguments for {tool_obj.name}: {exc}"
    except Exception as exc:  # noqa: BLE001 - surfaced to the model so it can recover
        return f"ERROR {type(exc).__name__}: {exc}"
