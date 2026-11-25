"""Teaching by demonstration: turn a session into a skill *proposal*.

:func:`build_from_session` replays a session's message list and builds a
level-2 skill from the tool calls that succeeded. Recording only ever
produces a proposal: the result still goes through ``skill_propose`` (chat)
or the ``atlas skills record`` review flow (CLI), so the full SKILL.md
preview, the always-ask rule and the provenance gate all apply unchanged.

Only tool *calls* are recorded, never tool *results*: every recorded step
runs through ``decide()`` again each time the skill runs, exactly like a
hand-written step. Parametrisation only uses literals the user typed — text
seen only in tool output is never turned into an input.
"""

from __future__ import annotations

import copy
import re
import string
from collections.abc import Collection, Mapping
from typing import Any

from .model import Skill, SkillError, SkillInput, SkillStep, validate
from .runtime import _classify

#: Body for a recorded skill when neither the model nor the user wrote one.
DEFAULT_RECORDED_BODY = "Run the recorded steps, then summarise the result for the user."

#: Tool calls that are never recorded as steps: a skill can neither teach,
#: forget nor nest skills (P2a validation would reject them anyway).
SKIPPED_RECORD_TOOLS = frozenset({"skill_use", "skill_propose", "skill_forget"})

#: Literals and values shorter than this are never parametrised.
_MIN_LITERAL = 3

#: Surrounding punctuation stripped from user-message tokens: ASCII plus the
#: common Unicode quotes/dashes — except ``/``, ``\\`` and ``~``, which are
#: meaningful at a path's edges (``/tmp/x``, ``C:\\temp``, ``~/notes``) and
#: must survive so a typed path parametrises whole.
_STRIP_CHARS = "".join(
    char
    for char in string.punctuation + "\u201c\u201d\u2018\u2019\u201a\u201e\u00ab\u00bb\u2026\u2014\u2013"
    if char not in "/\\~"
)

#: Whole quoted strings in user messages become literals of their own, so a
#: multi-word phrase parametrises as one input. The ASCII single-quote form
#: needs word boundaries so contractions ("don't") never match.
_QUOTED_PATTERNS = (
    re.compile(r'"([^"\n]+)"'),
    re.compile(r"(?<!\w)'([^'\n]+)'(?!\w)"),
    re.compile(r"\u201c([^\u201d\n]+)\u201d"),
    re.compile(r"\u2018([^\u2019\n]+)\u2019"),
)

#: A literal may replace its whole arg value or a whole segment bounded by
#: ``/``, ``\\``, whitespace, or the start/end. It never replaces a substring
#: bounded by ``.``, ``-``, ``:`` or ``@``, so hostnames, URLs and emails are
#: never split (R5).
def _boundary_pattern(literal: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![^/\\\s]){re.escape(literal)}(?![^/\\\s])")


def _registry_names(registry: Collection[str] | Collection[Any] | Mapping[str, Any] | None) -> set[str]:
    """Tool names from a registry given as names, Tools, or a name->Tool map."""
    if registry is None:
        return set()  # fail closed: every call is "missing from the registry"
    if isinstance(registry, Mapping):
        return {str(key) for key in registry}
    names: set[str] = set()
    for item in registry:
        name = getattr(item, "name", item)
        if isinstance(name, str):
            names.add(name)
    return names


def _call_parts(call: object) -> tuple[str | None, str | None, Any]:
    """The (id, name, arguments) of a tool call, as an object or a dict.

    Session messages carry :class:`ToolCall` objects in memory; anything
    reconstructed by hand (or from another store) may use plain dicts.
    """
    if isinstance(call, dict):
        return call.get("id"), call.get("name"), call.get("arguments")
    return (
        getattr(call, "id", None),
        getattr(call, "name", None),
        getattr(call, "arguments", None),
    )


def _recorded_steps(
    messages: list[dict], known: set[str]
) -> list[tuple[str, dict[str, Any]]]:
    """Every assistant tool call, in order, whose result was ok.

    Skipped: calls with no matching result, failed/denied/declined calls
    (one rule: keep a call only if its result was ok), ``skill_*`` calls,
    and calls to tools missing from the registry. An earlier failed attempt
    that a later call repeated is dropped by the same rule.
    """
    results: dict[str, str] = {}
    for message in messages:
        if not isinstance(message, dict) or message.get("role") != "tool":
            continue
        call_id = message.get("tool_call_id")
        if call_id is None or call_id in results:
            continue
        content = message.get("content")
        if content is None:
            # Missing or None content is not an ok result: skip the call.
            continue
        if isinstance(content, str):
            results[call_id] = content
        else:
            results[call_id] = str(content)
    steps: list[tuple[str, dict[str, Any]]] = []
    for message in messages:
        if not isinstance(message, dict) or message.get("role") != "assistant":
            continue
        for call in message.get("tool_calls") or []:
            call_id, name, args = _call_parts(call)
            if not isinstance(name, str) or name in SKIPPED_RECORD_TOOLS:
                continue
            if name not in known:
                continue
            if args is None:
                args = {}
            if not isinstance(args, dict):
                continue
            result = results.get(call_id) if call_id is not None else None
            if result is None or _classify(result) != "ok":
                continue
            steps.append((name, copy.deepcopy(args)))
    return steps


def _user_literals(
    messages: list[dict],
    *,
    skip_last_user: bool = False,
    excluded: Collection[str] = (),
) -> list[str]:
    """Literal values the user typed: whitespace tokens (3+ chars, surrounding
    punctuation stripped) plus whole quoted strings. Tool output is never
    consulted, so result-only text can never become an input.

    ``skip_last_user`` drops the current (last) user message — the save
    request itself — from the literals. ``excluded`` removes exact strings
    (the skill name and description) from the set (R5).
    """
    excluded_set = {
        item.strip() for item in excluded if isinstance(item, str) and item.strip()
    }
    user_indices = [
        index
        for index, message in enumerate(messages)
        if isinstance(message, dict) and message.get("role") == "user"
    ]
    skip_index = user_indices[-1] if (skip_last_user and user_indices) else None
    literals: list[str] = []
    seen: set[str] = set()

    def add(literal: str) -> None:
        literal = literal.strip()
        if literal in excluded_set:
            return
        if len(literal) >= _MIN_LITERAL and literal not in seen:
            seen.add(literal)
            literals.append(literal)

    for index, message in enumerate(messages):
        if index == skip_index:
            continue
        if not isinstance(message, dict) or message.get("role") != "user":
            continue
        content = message.get("content")
        if not isinstance(content, str):
            continue
        for pattern in _QUOTED_PATTERNS:
            for quoted in pattern.findall(content):
                add(quoted)
        for token in content.split():
            add(token.strip(_STRIP_CHARS))
    # Longest first (alphabetical for ties): at any position the longest
    # literal wins, so overlapping literals resolve deterministically.
    return sorted(literals, key=lambda lit: (-len(lit), lit))


class _InputNamer:
    """Assigns input names after the arg key; the same literal everywhere maps
    to the same input. Names are lowercase ``[a-z0-9_]``; a second literal
    under one key becomes ``<key>_2``, ``<key>_3``, …"""

    def __init__(self) -> None:
        self.by_literal: dict[str, str] = {}
        self.used: set[str] = set()

    def __call__(self, literal: str, key: str) -> str:
        existing = self.by_literal.get(literal)
        if existing is not None:
            return existing
        base = re.sub(r"[^a-z0-9_]", "_", (key or "").lower()) or "value"
        if base[0] not in "abcdefghijklmnopqrstuvwxyz_":
            base = "_" + base
        name, suffix = base, 2
        while name in self.used:
            name, suffix = f"{base}_{suffix}", suffix + 1
        self.used.add(name)
        self.by_literal[literal] = name
        return name


def _parametrize_value(
    value: Any,
    key: str,
    compiled: list[tuple[str, re.Pattern[str]]],
    namer: _InputNamer,
) -> Any:
    """Replace user-typed literals in a string arg value (recursing into
    nested dicts and lists) with ``{{input}}`` placeholders.

    Tool names, arg keys and non-string values are never touched; neither
    are values shorter than 3 characters. All matches are found on the
    original text first, so a replacement can never match inside an earlier
    placeholder.
    """
    if isinstance(value, str):
        if len(value) < _MIN_LITERAL:
            return value
        matches: list[tuple[int, int, str]] = []
        for literal, pattern in compiled:
            for match in pattern.finditer(value):
                matches.append((match.start(), match.end(), literal))
        if not matches:
            return value
        matches.sort(key=lambda item: (item[0], -(item[1] - item[0])))
        parts: list[str] = []
        pos = 0
        for start, end, literal in matches:
            if start < pos:  # overlaps a longer match already taken
                continue
            parts.append(value[pos:start])
            parts.append("{{" + namer(literal, key) + "}}")
            pos = end
        parts.append(value[pos:])
        return "".join(parts)
    if isinstance(value, list):
        return [
            _parametrize_value(item, key, compiled, namer) for item in value
        ]
    if isinstance(value, dict):
        return {
            item_key: _parametrize_value(
                item,
                item_key if isinstance(item_key, str) else key,
                compiled,
                namer,
            )
            for item_key, item in value.items()
        }
    return value


def take_last_turns(messages: list[dict], last: int) -> list[dict]:
    """Only the messages from the last ``last`` user turns onwards.

    A turn starts at a user message; fewer turns than asked keeps everything.
    """
    if last < 1:
        raise SkillError("--last must be at least 1")
    starts = [
        index for index, m in enumerate(messages) if m.get("role") == "user"
    ]
    if len(starts) <= last:
        return list(messages)
    return list(messages[starts[-last] :])


def build_from_session(
    messages: list[dict],
    name: Any,
    description: Any,
    registry: Collection[str] | Collection[Any] | Mapping[str, Any] | None,
    *,
    body: Any = None,
    triggers: Any = None,
    platforms: Any = None,
    skip_last_user: bool = False,
) -> Skill:
    """Build a level-2 skill proposal from a session's message list.

    Steps are the session's successful tool calls in order; ``allowed_tools``
    is exactly the set of tools in the steps; string arg values matching
    literals the user typed become ``{{inputs}}``. The result is validated
    with the P2a rules (name/description shape, known tools, forbidden
    tools, 64 KB cap, …); anything invalid raises :class:`SkillError` and
    nothing is saved by the caller.
    """
    known = _registry_names(registry)
    raw_steps = _recorded_steps(messages, known)
    if not raw_steps:
        raise SkillError("nothing to record: the session has no successful tool calls")
    excluded = [name, description]
    compiled = [
        (lit, _boundary_pattern(lit))
        for lit in _user_literals(
            messages, skip_last_user=skip_last_user, excluded=excluded
        )
    ]
    namer = _InputNamer()
    steps = [
        SkillStep(
            tool=tool_name,
            args=_parametrize_value(args, "", compiled, namer),
        )
        for tool_name, args in raw_steps
    ]
    if triggers is not None and not isinstance(triggers, list):
        raise SkillError("skill triggers must be a list of phrases")
    skill = Skill(
        name=name,
        description=description,
        body=body if body else DEFAULT_RECORDED_BODY,
        version=1,
        platforms=platforms,
        allowed_tools=sorted({tool_name for tool_name, _ in raw_steps}),
        inputs={
            input_name: SkillInput(type="string", default=literal)
            for literal, input_name in namer.by_literal.items()
        },
        steps=steps,
        triggers=list(triggers) if triggers is not None else [],
    )
    validate(skill, known)
    return skill
