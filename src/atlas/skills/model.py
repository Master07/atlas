"""Skills data model: ``SKILL.md`` parsing, rendering, validation, templating."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Callable

import yaml

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
PLACEHOLDER_RE = re.compile(r"\{\{(.*?)\}\}")

PLATFORMS = frozenset({"darwin", "win32", "linux"})
INPUT_TYPES = frozenset({"string", "number", "boolean"})

TOP_LEVEL_KEYS = frozenset(
    {
        "name",
        "kind",
        "description",
        "version",
        "platforms",
        "allowed_tools",
        "inputs",
        "steps",
        "triggers",
    }
)

MAX_DESCRIPTION_CHARS = 300

#: A rendered SKILL.md may not exceed 64 KiB.
MAX_SKILL_FILE_BYTES = 64 * 1024

#: ``skill_use`` caps what it returns to the model at 64K characters,
#: truncation marker included.
MAX_SKILL_OUTPUT_CHARS = 64 * 1024


class _StrictLoader(yaml.SafeLoader):
    """A SafeLoader that rejects duplicate mapping keys in the frontmatter."""


def _construct_mapping_no_duplicates(loader: _StrictLoader, node: yaml.MappingNode):
    """Build a mapping, raising :class:`yaml.YAMLError` on a duplicate key.

    Generator-style like the stdlib constructor it replaces, so anchored and
    recursive structures behave exactly as they do under ``safe_load``. The
    duplicate check runs on the keys as written, before ``<<`` merges expand:
    a merge override (the same key merged and explicit) is valid YAML and is
    accepted, with the explicit value winning as usual. ``<<`` keys are
    directives, not data, so repeats of ``<<`` itself are not duplicates.
    """
    seen: set = set()
    for key_node, _value_node in node.value:
        if key_node.tag == "tag:yaml.org,2002:merge":
            continue
        key = loader.construct_object(key_node, deep=True)
        try:
            duplicate = key in seen
        except TypeError:
            raise yaml.YAMLError(f"invalid frontmatter key {key!r}")
        if duplicate:
            raise yaml.YAMLError(f"duplicate frontmatter key {key!r}")
        try:
            seen.add(key)
        except TypeError:
            raise yaml.YAMLError(f"invalid frontmatter key {key!r}")
    loader.flatten_mapping(node)
    mapping: dict = {}
    yield mapping
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        mapping[key] = loader.construct_object(value_node, deep=False)


_StrictLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_no_duplicates,
)

#: Tools a skill must never smuggle in: it can neither teach nor forget
#: skills (P2a brief §1), and steps cannot nest skills via ``skill_use``.
FORBIDDEN_ALLOWED_TOOLS = frozenset({"skill_propose", "skill_forget", "tool_propose"})
FORBIDDEN_STEP_TOOLS = frozenset({"skill_propose", "skill_forget", "tool_propose", "skill_use"})


def _normalized_tool_name(name: object) -> str:
    """A tool name for forbidden-list comparison: stripped, lowercased."""
    return name.strip().lower() if isinstance(name, str) else ""


class SkillError(ValueError):
    """A skill definition (or template use) that is invalid."""


class SkillNotFound(SkillError):
    """No skill with that name exists in the store."""


@dataclass
class SkillInput:
    type: str  # "string" | "number" | "boolean"
    default: Any = None  # None means "no default" (the input is required)
    description: str = ""
    required: bool | None = None  # None preserves the existing default-based schema


@dataclass
class SkillStep:
    tool: str
    args: dict[str, Any] = field(default_factory=dict)
    save_as: str | None = None


@dataclass
class Skill:
    name: str
    description: str
    body: str = ""
    version: int = 1
    platforms: list[str] | None = None  # None = every platform
    allowed_tools: list[str] | None = None  # None = no narrowing
    inputs: dict[str, SkillInput] = field(default_factory=dict)
    steps: list[SkillStep] = field(default_factory=list)
    triggers: list[str] = field(default_factory=list)
    kind: str = "steps"
    code: str = ""
    manifest: str = ""


def _registry_names() -> set[str]:
    """All registered tool names, importing the tool package so it is populated."""
    # Importing the base module runs the tool package's __init__ first, which
    # registers every built-in tool as a side effect.
    from ..tools.base import _REGISTRY

    return set(_REGISTRY)


#: Unicode categories rejected in skill names, descriptions and triggers:
#: control (Cc: newlines, U+0085 NEL, DEL), format (Cf: zero-width
#: characters), and line/paragraph separators (Zl/Zp: U+2028/U+2029).
_INVISIBLE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})


def _invisible_char(text: str) -> str | None:
    """The first control/format/separator character in ``text``, or None."""
    for char in text:
        if unicodedata.category(char) in _INVISIBLE_CATEGORIES:
            return char
    return None


def _invisible_error(what: str, value: str, char: str) -> SkillError:
    return SkillError(
        f"{what} {value!r} must not contain newlines, control or invisible "
        f"format characters (found U+{ord(char):04X})"
    )


def validate(skill: Skill, known_tools: set[str] | None = None) -> None:
    """Reject an invalid skill, raising :class:`SkillError`."""
    if skill.kind not in ("steps", "tool"):
        raise SkillError("unknown skill kind: expected steps or tool")
    if skill.kind == "tool" and skill.steps:
        raise SkillError("tool skills must not have steps")
    if isinstance(skill.name, str):
        bad_name = _invisible_char(skill.name)
        if bad_name is not None:
            raise _invisible_error("skill name", skill.name, bad_name)
    if not isinstance(skill.name, str) or not NAME_RE.match(skill.name):
        raise SkillError(
            f"invalid skill name {skill.name!r}: use 1-41 chars of a-z, 0-9 and '-'"
        )
    if not isinstance(skill.description, str) or not skill.description.strip():
        raise SkillError(f"skill {skill.name!r} is missing its description")
    if len(skill.description) > MAX_DESCRIPTION_CHARS:
        raise SkillError(
            f"skill {skill.name!r} description is {len(skill.description)} chars "
            f"(max {MAX_DESCRIPTION_CHARS})"
        )
    bad_description = _invisible_char(skill.description)
    if bad_description is not None:
        raise _invisible_error(
            f"skill {skill.name!r} description", skill.description, bad_description
        )
    if not isinstance(skill.version, int) or isinstance(skill.version, bool):
        raise SkillError(f"skill {skill.name!r} version must be an integer")
    if skill.version < 1:
        raise SkillError(f"skill {skill.name!r} version must be >= 1")
    if not isinstance(skill.body, str):
        raise SkillError(f"skill {skill.name!r} body must be text")

    if skill.platforms is not None:
        if not isinstance(skill.platforms, list) or any(
            not isinstance(p, str) for p in skill.platforms
        ):
            raise SkillError(f"skill {skill.name!r} platforms must be a list of strings")
        for plat in skill.platforms:
            if plat not in PLATFORMS:
                raise SkillError(
                    f"skill {skill.name!r} has unknown platform {plat!r} "
                    f"(expected one of {sorted(PLATFORMS)})"
                )

    names = known_tools if known_tools is not None else _registry_names()
    if skill.name.replace('-', '_') in _registry_names():
        raise SkillError("skill name collides with a built-in tool")
    def learned(name):
        return bool(re.fullmatch(r"learned_[a-z0-9][a-z0-9_]{0,40}", name))

    if skill.allowed_tools is not None:
        if not isinstance(skill.allowed_tools, list) or any(
            not isinstance(t, str) for t in skill.allowed_tools
        ):
            raise SkillError(
                f"skill {skill.name!r} allowed_tools must be a list of tool names"
            )
        for tool_name in skill.allowed_tools:
            forbidden = _normalized_tool_name(tool_name)
            if forbidden in FORBIDDEN_ALLOWED_TOOLS:
                why = (
                    "a skill can never teach skills"
                    if forbidden == "skill_propose"
                    else "a skill can never forget skills"
                )
                raise SkillError(
                    f"skill {skill.name!r} must not list {forbidden} "
                    f"in allowed_tools: {why}"
                )
            if tool_name not in names and not learned(tool_name):
                raise SkillError(
                    f"skill {skill.name!r} allows unknown tool {tool_name!r}"
                )

    if not isinstance(skill.inputs, dict):
        raise SkillError(f"skill {skill.name!r} inputs must be a mapping")
    for input_name, spec in skill.inputs.items():
        if not isinstance(input_name, str) or not IDENT_RE.match(input_name):
            raise SkillError(
                f"skill {skill.name!r} has invalid input name {input_name!r}"
            )
        if not isinstance(spec, SkillInput):
            raise SkillError(
                f"skill {skill.name!r} input {input_name!r} must be a mapping "
                "with a type"
            )
        if spec.required is not None and not isinstance(spec.required, bool):
            raise SkillError("input required must be a boolean")
        if not isinstance(spec.description, str):
            raise SkillError("input description must be text")
        if not isinstance(spec.type, str) or spec.type not in INPUT_TYPES:
            raise SkillError(
                f"skill {skill.name!r} input {input_name!r} has unknown type "
                f"{spec.type!r} (expected one of {sorted(INPUT_TYPES)})"
            )
        if spec.default is not None and not value_matches_type(spec.type, spec.default):
            raise SkillError(
                f"skill {skill.name!r} input {input_name!r} default "
                f"{spec.default!r} is not a {spec.type}"
            )

    if not isinstance(skill.steps, list):
        raise SkillError(f"skill {skill.name!r} steps must be a list")
    for index, step in enumerate(skill.steps):
        where = f"skill {skill.name!r} step {index + 1}"
        if not isinstance(step, SkillStep):
            raise SkillError(f"{where} must be a mapping with a tool")
        if not isinstance(step.tool, str):
            raise SkillError(f"{where} tool must be a tool name")
        forbidden = _normalized_tool_name(step.tool)
        if forbidden in FORBIDDEN_STEP_TOOLS:
            why = {
                "skill_propose": "a skill can never teach skills",
                "skill_forget": "a skill can never forget skills",
                "skill_use": "skills cannot nest",
                "tool_propose": "a skill can never teach tools",
            }[forbidden]
            raise SkillError(f"{where} must not call {forbidden}: {why}")
        if learned(step.tool) and (skill.allowed_tools is None or step.tool not in skill.allowed_tools):
            raise SkillError(f"{where} needs an explicit learned tool in allowed_tools")
        if step.tool not in names and not learned(step.tool):
            raise SkillError(f"{where} calls unknown tool {step.tool!r}")
        if skill.allowed_tools is not None and step.tool not in skill.allowed_tools:
            raise SkillError(
                f"{where} calls {step.tool!r} which is not in allowed_tools"
            )
        if not isinstance(step.args, dict) or any(
            not isinstance(k, str) for k in step.args
        ):
            raise SkillError(f"{where} args must be a mapping with string keys")
        if step.save_as is not None and (
            not isinstance(step.save_as, str) or not IDENT_RE.match(step.save_as)
        ):
            raise SkillError(f"{where} has invalid save_as {step.save_as!r}")

    if not isinstance(skill.triggers, list) or any(
        not isinstance(t, str) or not t.strip() for t in skill.triggers
    ):
        raise SkillError(f"skill {skill.name!r} triggers must be a list of phrases")
    for trigger in skill.triggers:
        bad_trigger = _invisible_char(trigger)
        if bad_trigger is not None:
            raise _invisible_error(
                f"skill {skill.name!r} trigger", trigger, bad_trigger
            )

    # Last: the structure above is sound, so rendering is safe (and rendering
    # here does not re-validate, so there is no recursion).
    try:
        size = len(_render_unchecked(skill).encode("utf-8"))
    except yaml.YAMLError as exc:
        raise SkillError(f"skill {skill.name!r} cannot be rendered: {exc}") from exc
    if size > MAX_SKILL_FILE_BYTES:
        raise SkillError(
            f"skill {skill.name!r} is {size} bytes as SKILL.md (max 64 KB)"
        )


def value_matches_type(type_name: str, value: Any) -> bool:
    """True when a runtime value fits an input ``type`` (string/number/boolean)."""
    if type_name == "string":
        return isinstance(value, str)
    if type_name == "boolean":
        return isinstance(value, bool)
    if type_name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    return False


def _parse_inputs_block(
    raw: Any,
    *,
    mapping_error: str,
    entry_error: Callable[[Any], str],
) -> dict[str, SkillInput]:
    """Shape-check a raw ``inputs`` mapping into :class:`SkillInput` values.

    Shared by :func:`parse` and :func:`build_skill`; only the error wording
    differs between SKILL.md source and tool arguments.
    """
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise SkillError(mapping_error)
    out: dict[str, SkillInput] = {}
    for input_name, spec in raw.items():
        if not isinstance(spec, dict):
            raise SkillError(entry_error(input_name))
        out[input_name] = SkillInput(
            type=spec.get("type", ""),
            default=spec.get("default"),
            description=spec.get("description", "") or "",
            required=spec.get("required"),
        )
    return out


def _parse_steps_block(
    raw: Any,
    *,
    list_error: str,
    entry_error: str,
) -> list[SkillStep]:
    """Shape-check raw ``steps`` into :class:`SkillStep` values (shared, see above)."""
    if raw is None:
        raw = []
    if not isinstance(raw, list):
        raise SkillError(list_error)
    out: list[SkillStep] = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise SkillError(entry_error)
        out.append(
            SkillStep(
                tool=entry.get("tool", ""),
                args=entry.get("args") or {},
                save_as=entry.get("save_as"),
            )
        )
    return out


def _split_frontmatter(text: str) -> tuple[str, str]:
    normalized = text.replace("\r\n", "\n")
    lines = normalized.split("\n")
    if not lines or lines[0].strip() != "---":
        raise SkillError("SKILL.md must start with a '---' frontmatter fence")
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            return "\n".join(lines[1:i]), "\n".join(lines[i + 1 :])
    raise SkillError("SKILL.md frontmatter is missing its closing '---'")


def parse(text: str, known_tools: set[str] | None = None) -> Skill:
    """Parse ``SKILL.md`` source into a validated :class:`Skill`.

    Only the :class:`_StrictLoader` (a :class:`yaml.SafeLoader` subclass that
    also rejects duplicate keys) is used, never an unsafe loader. ``known_tools``
    replaces the global tool registry for validation (a role pack names its own
    per-task connector tools); the forbidden-tool checks always apply.
    """
    front, body = _split_frontmatter(text)
    try:
        data = yaml.load(front, Loader=_StrictLoader)
    except yaml.YAMLError as exc:
        raise SkillError(f"invalid SKILL.md frontmatter: {exc}") from exc
    if data is None:
        raise SkillError("SKILL.md frontmatter is empty")
    if not isinstance(data, dict):
        raise SkillError("SKILL.md frontmatter must be a mapping")
    unknown = sorted(str(k) for k in data if k not in TOP_LEVEL_KEYS)
    if unknown:
        raise SkillError(f"SKILL.md has unknown frontmatter keys: {', '.join(unknown)}")

    inputs = _parse_inputs_block(
        data.get("inputs", {}),
        mapping_error="SKILL.md inputs must be a mapping",
        entry_error=lambda name: f"SKILL.md input {name!r} must be a mapping",
    )
    if data.get("kind") == "tool" and "steps" in data:
        raise SkillError("tool skills must not declare steps")
    steps = _parse_steps_block(
        data.get("steps", []),
        list_error="SKILL.md steps must be a list",
        entry_error="SKILL.md steps must be mappings with a tool",
    )

    skill = Skill(
        kind=data.get("kind", "steps"),
        name=data.get("name", ""),
        description=data.get("description", ""),
        body=body,
        version=data.get("version", 0),
        platforms=data.get("platforms"),
        allowed_tools=data.get("allowed_tools"),
        inputs=inputs,
        steps=steps,
        triggers=data.get("triggers") or [],
    )
    validate(skill, known_tools)
    return skill


def build_skill(
    name: Any,
    description: Any,
    body: Any,
    inputs: Any = None,
    steps: Any = None,
    allowed_tools: Any = None,
    triggers: Any = None,
    platforms: Any = None,
    known_tools: set[str] | None = None,
) -> Skill:
    """Build a validated :class:`Skill` from ``skill_propose`` arguments.

    Model-supplied values are checked structurally (right shapes, right scalar
    types) and then by :func:`validate`; anything off is a :class:`SkillError`.
    The version is provisional — the store assigns the real one at save time.
    """
    if not isinstance(name, str):
        raise SkillError(f"skill name must be a string, got {name!r}")
    if not isinstance(description, str):
        raise SkillError("skill description must be a string")
    if not isinstance(body, str):
        raise SkillError("skill body must be a string")

    parsed_inputs = _parse_inputs_block(
        inputs,
        mapping_error="skill inputs must be an object of name -> spec",
        entry_error=lambda name: f"skill input {name!r} must be an object with a type",
    )
    parsed_steps = _parse_steps_block(
        steps,
        list_error="skill steps must be a list of {tool, args?, save_as?}",
        entry_error="skill steps must be objects with a tool",
    )

    if triggers is not None and not isinstance(triggers, list):
        raise SkillError("skill triggers must be a list of phrases")
    skill = Skill(
        name=name,
        description=description,
        body=body,
        version=1,
        platforms=platforms,
        allowed_tools=allowed_tools,
        inputs=parsed_inputs,
        steps=parsed_steps,
        triggers=list(triggers) if triggers is not None else [],
    )
    validate(skill, known_tools)
    return skill


def render(skill: Skill) -> str:
    """Render a :class:`Skill` back to ``SKILL.md`` source.

    ``parse(render(skill))`` returns an equal skill.
    """
    validate(skill)
    return _render_unchecked(skill)


def _render_unchecked(skill: Skill) -> str:
    """Render without validating (for :func:`validate`'s own size check)."""
    front: dict[str, Any] = {
        "name": skill.name,
        "description": skill.description,
        "version": skill.version,
    }
    if skill.kind != "steps":
        front["kind"] = skill.kind
    if skill.platforms is not None:
        front["platforms"] = list(skill.platforms)
    if skill.allowed_tools is not None:
        front["allowed_tools"] = list(skill.allowed_tools)
    if skill.inputs:
        front["inputs"] = {
            name: {
                key: value
                for key, value in (
                    ("type", spec.type),
                    ("required", spec.required),
                    ("default", spec.default),
                    ("description", spec.description),
                )
                if key == "type"
                or (key == "required" and value is not None)
                or (key == "default" and value is not None)
                or (key == "description" and value)
            }
            for name, spec in skill.inputs.items()
        }
    if skill.steps:
        front["steps"] = [
            {
                key: value
                for key, value in (
                    ("tool", step.tool),
                    ("args", dict(step.args)),
                    ("save_as", step.save_as),
                )
                if key == "tool"
                or (key == "args" and value)
                or (key == "save_as" and value is not None)
            }
            for step in skill.steps
        ]
    if skill.triggers:
        front["triggers"] = list(skill.triggers)
    dumped = yaml.safe_dump(front, sort_keys=False, allow_unicode=True)
    return f"---\n{dumped}---\n{skill.body}"


def _to_text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return ""
    return str(value)


def substitute(
    value: Any,
    values: dict[str, Any],
    quote: Callable[[str], str] | None = None,
) -> Any:
    """Fill ``{{name}}`` placeholders from ``values`` (inputs + ``save_as``).

    Only plain-name substitution exists: no expressions, no filters. An unknown
    or malformed placeholder is a :class:`SkillError`. ``quote``, when given,
    transforms every substituted value (used for shell quoting); template text
    outside placeholders is never quoted.
    """
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            raw = match.group(1)
            name = raw.strip()
            if not IDENT_RE.match(name):
                raise SkillError(f"invalid placeholder '{{{{{raw}}}}}': want {{{{name}}}}")
            if name not in values:
                raise SkillError(f"unknown placeholder '{{{{{name}}}}}': no such input")
            text = _to_text(values[name])
            return quote(text) if quote is not None else text

        return PLACEHOLDER_RE.sub(replace, value)
    if isinstance(value, list):
        return [substitute(item, values, quote) for item in value]
    if isinstance(value, dict):
        return {key: substitute(item, values, quote) for key, item in value.items()}
    return value
