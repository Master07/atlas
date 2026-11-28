"""Skill tools: ``skill_use`` (safe), ``skill_propose`` + ``skill_forget`` (confirm).

These are registered like any other tool so the model sees them, but the
agent loop intercepts them in ``_execute`` (narrowing, the policy gate, the
approval preview and step execution all live there). The functions below only
run when a skill tool is invoked outside the loop, which cannot execute a
skill — so they fail closed.
"""

from __future__ import annotations

from typing import Any

from .base import tool

_LOOP_ONLY = "ERROR this tool only runs through the agent loop"


@tool(
    "skill_use",
    "Run a taught skill: its steps execute through the normal policy gate and "
    "its body is loaded into context. Use it when a request matches a skill.",
    {
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Skill name."},
            "inputs": {
                "type": "object",
                "description": "Skill inputs (defaults apply).",
                "default": {},
            },
        },
        "required": ["name"],
    },
    risk="safe",
)
def skill_use(name: str, inputs: dict[str, Any] | None = None) -> str:
    return _LOOP_ONLY  # pragma: no cover - the loop intercepts skill_use first


@tool(
    "skill_propose",
    "Draft a new skill (or a new version) from plain English and save it after "
    "the user approves the full SKILL.md preview. Never callable from a skill. "
    "With record=true the steps, inputs and allowed_tools are filled in from "
    "this session's successful tool calls (teaching by demonstration).",
    {
        "type": "object",
        "properties": {
            "name": {"type": "string", "description": "Skill name (a-z, 0-9, '-')."},
            "description": {
                "type": "string",
                "description": "One line, shown when the skill is listed.",
            },
            "body": {"type": "string", "description": "The Markdown body."},
            "record": {
                "type": "boolean",
                "description": (
                    "Build steps/inputs/allowed_tools from this session's "
                    "successful tool calls. The recording wins over any "
                    "explicit steps/inputs in the call."
                ),
            },
            "inputs": {
                "type": "object",
                "description": "Name -> {type, default?, description?}.",
            },
            "steps": {
                "type": "array",
                "description": "Deterministic steps: [{tool, args?, save_as?}].",
                "items": {"type": "object"},
            },
            "allowed_tools": {
                "type": "array",
                "description": "Narrows the tool set while the skill runs.",
                "items": {"type": "string"},
            },
            "triggers": {
                "type": "array",
                "description": "Phrases that activate the skill directly.",
                "items": {"type": "string"},
            },
            "platforms": {
                "type": "array",
                "description": "Subset of [darwin, win32, linux]; omit for all.",
                "items": {"type": "string"},
            },
        },
        "required": ["name", "description", "body"],
    },
    risk="confirm",
)
def skill_propose(
    name: str,
    description: str,
    body: str,
    inputs: dict[str, Any] | None = None,
    steps: list[dict[str, Any]] | None = None,
    allowed_tools: list[str] | None = None,
    triggers: list[str] | None = None,
    platforms: list[str] | None = None,
    record: bool = False,
) -> str:
    return _LOOP_ONLY  # pragma: no cover - the loop intercepts skill_propose first


@tool(
    "skill_forget",
    "Disable a skill by name. It stays on disk with its history; it just stops "
    "being listed or triggered.",
    {
        "type": "object",
        "properties": {"name": {"type": "string", "description": "Skill name."}},
        "required": ["name"],
    },
    risk="confirm",
)
def skill_forget(name: str) -> str:
    return _LOOP_ONLY  # pragma: no cover - the loop intercepts skill_forget first


@tool(
    "tool_propose",
    "Propose a new Python tool or a new version. The user must review the "
    "permissions and full code or diff. Approved tools are saved disabled.",
    {
        "type": "object",
        "properties": {
            "name": {"type": "string"},
            "description": {"type": "string", "description": "One plain sentence of what it can do."},
            "inputs": {"type": "object", "description": "Name -> {type, required?, description?}."},
            "code": {"type": "string", "description": "Complete tool.py defining def run(ctx, **args) or named arguments."},
            "manifest": {"type": "string", "description": "manifest.toml with [permissions]: hosts, programs, read_paths, write_paths."},
            "when_to_use": {"type": "string"},
        },
        "required": ["name", "description", "inputs", "code", "manifest", "when_to_use"],
    },
    risk="confirm",
)
def tool_propose(name: str, description: str, inputs: dict, code: str, manifest: str, when_to_use: str) -> str:
    return _LOOP_ONLY
