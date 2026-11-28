"""Skill execution: input checking, deterministic steps, shell quoting.

Steps run through whatever executor the caller passes — the agent loop passes
its own ``_execute``, so the policy gate, confirmations and cwd default apply
exactly as they do for a model-issued call. Nothing here calls a tool
directly, so no step can skip ``decide()``.
"""

from __future__ import annotations

import shlex
from typing import Any, Callable

from .model import MAX_SKILL_OUTPUT_CHARS, Skill, SkillError, substitute, value_matches_type

#: Prefixes the agent loop uses for refused tool results. Steps classify on
#: these; the steps tests pin them against real loop output so a wording
#: change in the loop breaks loudly instead of silently misclassifying.
DENIED_PREFIX = "DENIED"
ERROR_PREFIX = "ERROR"
DECLINED_PREFIX = "Tool not approved"
STOPPED_PREFIX = "STOPPED"


def coerce_inputs(skill: Skill, raw: dict[str, Any] | None) -> dict[str, Any]:
    """Check caller inputs against the skill's ``inputs`` spec.

    Applies defaults, rejects unknown names, missing required inputs and
    mistyped values. No coercion: a string is never silently read as a number.
    """
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise SkillError(f"skill {skill.name!r} inputs must be an object")
    unknown = sorted(str(k) for k in raw if k not in skill.inputs)
    if unknown:
        raise SkillError(
            f"skill {skill.name!r} has no inputs named: {', '.join(unknown)}"
        )
    out: dict[str, Any] = {}
    for name, spec in skill.inputs.items():
        if name in raw:
            value = raw[name]
            if not value_matches_type(spec.type, value):
                raise SkillError(
                    f"skill {skill.name!r} input {name!r} must be a {spec.type}"
                )
            out[name] = value
        elif spec.default is not None:
            out[name] = spec.default
        else:
            raise SkillError(
                f"skill {skill.name!r} needs input {name!r} ({spec.type})"
            )
    return out


#: Unicode quotes PowerShell treats as string delimiters: a value holding
#: one would close the single-quoted string early, so win32 rejects them.
_WIN_QUOTE_CHARS = frozenset("\u2018\u2019\u201a\u201b\u201c\u201d\u201e\u201f")


def quote_shell_value(value: str, platform_name: str) -> str:
    """Quote one substituted value for ``shell_run.command``.

    POSIX uses :func:`shlex.quote`; win32 uses a PowerShell single-quoted
    string with ``'`` doubled. A value containing a newline or NUL is rejected
    outright — it can never be quoted safely into one command line — as is a
    value containing a Unicode quote on win32.
    """
    if "\n" in value or "\r" in value or "\0" in value:
        raise SkillError("a value with a newline or NUL cannot go into shell_run")
    if platform_name == "win32":
        if any(char in _WIN_QUOTE_CHARS for char in value):
            raise SkillError(
                "a value with a Unicode quote (U+2018-U+201F) cannot go "
                "into shell_run on Windows: PowerShell would close the string early"
            )
        return "'" + value.replace("'", "''") + "'"
    return shlex.quote(value)


def _classify(result: str) -> str:
    if result.startswith(STOPPED_PREFIX):
        return "stopped"
    if result.startswith(DENIED_PREFIX):
        return "denied"
    if result.startswith(DECLINED_PREFIX):
        return "declined"
    if result.startswith(ERROR_PREFIX):
        return "error"
    return "ok"


def _step_args(
    tool_name: str, args: dict[str, Any], values: dict[str, Any], platform_name: str
) -> dict[str, Any]:
    """Fill a step's args; only ``shell_run.command`` values get quoted."""
    if tool_name != "shell_run":
        filled = substitute(args, values)
        assert isinstance(filled, dict)
        return filled
    out: dict[str, Any] = {}
    for key, item in args.items():
        if key == "command" and isinstance(item, str):
            out[key] = substitute(
                item, values, lambda s: quote_shell_value(s, platform_name)
            )
        else:
            out[key] = substitute(item, values)
    return out


def execute_skill(
    skill: Skill,
    values: dict[str, Any],
    executor: Callable[[str, dict[str, Any]], str],
    *,
    platform_name: str,
) -> str:
    """Run a skill's steps in order through ``executor``.

    Returns the skill body with values filled in, plus the saved step outputs.
    A step that is denied, declined or errors — or whose template fails —
    stops the skill; the result names the step and the reason. Stopped
    results start with ``ERROR`` so an outer skill classifies a failed
    nested skill as an error and stops too, instead of continuing.
    """
    saved: dict[str, Any] = dict(values)
    outputs: list[tuple[str, str]] = []
    for index, step in enumerate(skill.steps, start=1):
        try:
            args = _step_args(step.tool, step.args, saved, platform_name)
        except SkillError as exc:
            return (
                f"ERROR skill {skill.name!r} stopped at step {index} "
                f"({step.tool}): {exc}"
            )
        result = executor(step.tool, args)
        outcome = _classify(result)
        if outcome == "stopped":
            # Starts with STOPPED, so an outer skill and the agent stop as well.
            return f"STOPPED skill {skill.name!r} at step {index} ({step.tool}): {result}"
        if outcome != "ok":
            why = {
                "denied": f"denied: {result}",
                "declined": f"declined (not approved): {result}",
                "error": result,
            }[outcome]
            return (
                f"ERROR skill {skill.name!r} stopped at step {index} "
                f"({step.tool}): {why}"
            )
        if step.save_as:
            saved[step.save_as] = result
            outputs.append((step.save_as, result))
    try:
        body = substitute(skill.body, saved)
    except SkillError as exc:
        return f"ERROR skill {skill.name!r} failed: {exc}"
    assert isinstance(body, str)
    parts = [body] if body.strip() else []
    if outputs:
        rendered = "\n".join(f"### {name}\n{text}" for name, text in outputs)
        parts.append(f"Step outputs:\n{rendered}")
    if not parts:
        return f"skill {skill.name!r} ran successfully with no output"
    text = "\n\n".join(parts)
    # Cap what reaches the model (step outputs can be arbitrarily large);
    # counted in characters so multibyte text is never split mid-character.
    # The slice leaves room for the marker, so the total never exceeds the cap.
    if len(text) > MAX_SKILL_OUTPUT_CHARS:
        marker = "\n\n[truncated: skill output exceeded 64 KB]"
        text = text[: MAX_SKILL_OUTPUT_CHARS - len(marker)] + marker
    return text
