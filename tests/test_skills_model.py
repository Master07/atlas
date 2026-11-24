"""Skills model: parse/render round-trip plus each validation rejection."""

from __future__ import annotations

import pytest

import atlas.tools  # noqa: F401  (registers tools for name validation)
from atlas.skills.model import (
    Skill,
    SkillError,
    SkillInput,
    SkillStep,
    build_skill,
    parse,
    render,
    substitute,
    validate,
)

FULL = """---
name: standup
description: Prepare my daily standup from recent commits.
version: 3
platforms: [darwin, win32]
allowed_tools: [fs_read, shell_run]
inputs:
  since:
    type: string
    default: yesterday
  count:
    type: number
    default: 5
  all: {type: boolean}
steps:
  - tool: shell_run
    args: {command: 'git log --since={{since}} -n {{count}}'}
    save_as: commits
  - tool: fs_read
    args: {path: notes.md}
    save_as: notes
triggers: [standup, prep standup]
---
Write three bullets from {{commits}} and {{notes}}. Flag {{all}}.
"""


def test_round_trip_full_skill() -> None:
    skill = parse(FULL)
    assert skill.name == "standup"
    assert skill.version == 3
    assert skill.inputs["since"].default == "yesterday"
    assert skill.inputs["count"].default == 5
    assert skill.inputs["all"].default is None
    assert skill.steps[0].save_as == "commits"
    assert skill.triggers == ["standup", "prep standup"]
    assert parse(render(skill)) == skill


def test_round_trip_minimal_skill() -> None:
    skill = parse("---\nname: hi\ndescription: Say hi.\nversion: 1\n---\nHello.\n")
    assert skill.body == "Hello.\n"
    assert skill.platforms is None
    assert skill.allowed_tools is None
    assert skill.inputs == {}
    assert skill.steps == []
    assert skill.triggers == []
    assert parse(render(skill)) == skill


def test_round_trip_empty_body() -> None:
    skill = parse("---\nname: hi\ndescription: Say hi.\nversion: 1\n---\n")
    assert skill.body == ""
    assert parse(render(skill)) == skill


def test_parse_rejects_unknown_keys() -> None:
    with pytest.raises(SkillError, match="unknown frontmatter keys"):
        parse("---\nname: x\ndescription: d\nversion: 1\nbogus: 1\n---\n")


@pytest.mark.parametrize(
    "name", ["Standup", "has space", "", "x" * 42, "-lead", "UPPER", "a_b"]
)
def test_parse_rejects_bad_name(name: str) -> None:
    with pytest.raises(SkillError, match="invalid skill name"):
        parse(f"---\nname: {name!r}\ndescription: d\nversion: 1\n---\n")


def test_parse_accepts_41_char_name() -> None:
    name = "a" + "b" * 40
    assert parse(f"---\nname: {name}\ndescription: d\nversion: 1\n---\n").name == name


def test_parse_rejects_missing_description() -> None:
    with pytest.raises(SkillError, match="missing its description"):
        parse("---\nname: x\nversion: 1\n---\n")
    with pytest.raises(SkillError, match="missing its description"):
        parse("---\nname: x\ndescription: ''\nversion: 1\n---\n")


def test_parse_rejects_long_description() -> None:
    with pytest.raises(SkillError, match="max 300"):
        parse(f"---\nname: x\ndescription: {'d' * 301}\nversion: 1\n---\n")


@pytest.mark.parametrize(
    "description",
    ["a\nb", "a\rb", "a\r\nb", "a\tb", "a\x00b", "a\x1bb", "a\x7fb"],
)
def test_rejects_newlines_and_control_chars_in_description(description: str) -> None:
    with pytest.raises(SkillError, match="control|newline"):
        build_skill("x", description, "b")


def test_parse_rejects_multiline_description() -> None:
    with pytest.raises(SkillError, match="control|newline"):
        parse('---\nname: x\ndescription: "line one\\nline two"\nversion: 1\n---\n')


@pytest.mark.parametrize(
    "char",
    [
        "\u0085",  # NEL (Cc)
        "\u2028",  # line separator (Zl)
        "\u2029",  # paragraph separator (Zp)
        "\u200b",  # zero-width space (Cf)
        "\u200c",  # zero-width non-joiner (Cf)
        "\u200d",  # zero-width joiner (Cf)
        "\ufeff",  # zero-width no-break space (Cf)
    ],
)
@pytest.mark.parametrize("field", ["description", "name", "triggers"])
def test_n6_rejects_invisible_chars_in_description_name_triggers(
    field: str, char: str
) -> None:
    kwargs: dict = {"description": "d", "body": "b"}
    if field == "description":
        kwargs["description"] = f"a{char}b"
        name = "x"
    elif field == "name":
        name = f"a{char}b"
    else:
        name = "x"
        kwargs["triggers"] = [f"go{char}"]
    with pytest.raises(SkillError, match="control|invisible"):
        build_skill(name, kwargs["description"], kwargs["body"],
                    triggers=kwargs.get("triggers"))


def test_rejects_skill_md_over_64kb() -> None:
    with pytest.raises(SkillError, match="64 KB"):
        build_skill("x", "d", "x" * 70000)


def test_parse_rejects_skill_md_over_64kb() -> None:
    with pytest.raises(SkillError, match="64 KB"):
        parse(f"---\nname: x\ndescription: d\nversion: 1\n---\n{'y' * 70000}\n")


def test_skill_md_at_exactly_64kb_is_allowed() -> None:
    from atlas.skills.model import MAX_SKILL_FILE_BYTES

    header_len = len(render(build_skill("x", "d", "")).encode("utf-8"))
    body = "x" * (MAX_SKILL_FILE_BYTES - header_len)
    skill = build_skill("x", "d", body)
    assert len(render(skill).encode("utf-8")) == MAX_SKILL_FILE_BYTES
    with pytest.raises(SkillError, match="64 KB"):
        build_skill("x", "d", body + "x")


def test_parse_rejects_bad_platform() -> None:
    with pytest.raises(SkillError, match="unknown platform"):
        parse("---\nname: x\ndescription: d\nversion: 1\nplatforms: [amiga]\n---\n")


def test_parse_rejects_unknown_allowed_tool() -> None:
    with pytest.raises(SkillError, match="unknown tool"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "allowed_tools: [not_a_tool]\n---\n"
        )


def test_parse_rejects_unknown_step_tool() -> None:
    with pytest.raises(SkillError, match="unknown tool"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "steps:\n  - tool: not_a_tool\n---\n"
        )


def test_parse_rejects_step_tool_outside_allowed() -> None:
    with pytest.raises(SkillError, match="not in allowed_tools"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "allowed_tools: [fs_read]\nsteps:\n  - tool: shell_run\n---\n"
        )


def test_parse_rejects_skill_propose_in_allowed_tools() -> None:
    with pytest.raises(SkillError, match="can never teach skills"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "allowed_tools: [skill_propose]\n---\n"
        )


def test_parse_rejects_skill_propose_in_steps() -> None:
    with pytest.raises(SkillError, match="can never teach skills"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "steps:\n  - tool: skill_propose\n---\n"
        )


def test_parse_rejects_skill_forget_in_allowed_tools() -> None:
    with pytest.raises(SkillError, match="can never forget skills"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "allowed_tools: [skill_forget]\n---\n"
        )


def test_parse_rejects_skill_forget_in_steps() -> None:
    with pytest.raises(SkillError, match="can never forget skills"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "steps:\n  - tool: skill_forget\n---\n"
        )


def test_parse_rejects_skill_use_in_steps() -> None:
    with pytest.raises(SkillError, match="cannot nest"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "steps:\n  - tool: skill_use\n---\n"
        )


def test_parse_allows_skill_use_in_allowed_tools() -> None:
    skill = parse(
        "---\nname: x\ndescription: d\nversion: 1\n"
        "allowed_tools: [skill_use, fs_read]\n---\n"
    )
    assert skill.allowed_tools == ["skill_use", "fs_read"]


@pytest.mark.parametrize("smuggled", [" Skill_Forget ", "SKILL_FORGET", "\tskill_forget\n"])
def test_forbidden_allowed_tools_match_case_insensitively(smuggled: str) -> None:
    with pytest.raises(SkillError, match="skill_forget"):
        build_skill("x", "d", "b", allowed_tools=[smuggled])


@pytest.mark.parametrize(
    "smuggled",
    [" Skill_Propose ", "SKILL_FORGET", " skill_use\t", "Skill_Use"],
)
def test_forbidden_step_tools_match_case_insensitively(smuggled: str) -> None:
    with pytest.raises(SkillError, match="must not call"):
        build_skill("x", "d", "b", steps=[{"tool": smuggled}])


@pytest.mark.parametrize("version", [0, -1, "3", True, 2.5])
def test_parse_rejects_bad_version(version) -> None:
    with pytest.raises(SkillError, match="version"):
        parse(f"---\nname: x\ndescription: d\nversion: {version!r}\n---\n")


def test_parse_rejects_bad_input_type() -> None:
    with pytest.raises(SkillError, match="unknown type"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "inputs:\n  n: {type: date}\n---\n"
        )


def test_parse_rejects_mistyped_default() -> None:
    with pytest.raises(SkillError, match="not a number"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "inputs:\n  n: {type: number, default: soon}\n---\n"
        )
    with pytest.raises(SkillError, match="not a boolean"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "inputs:\n  n: {type: boolean, default: 1}\n---\n"
        )


def test_parse_rejects_bad_input_name() -> None:
    with pytest.raises(SkillError, match="invalid input name"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "inputs:\n  'has-dash': {type: string}\n---\n"
        )


def test_parse_rejects_bad_save_as() -> None:
    with pytest.raises(SkillError, match="invalid save_as"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "steps:\n  - {tool: fs_read, save_as: 'no good'}\n---\n"
        )


def test_parse_rejects_non_mapping_args() -> None:
    with pytest.raises(SkillError, match="args must be a mapping"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "steps:\n  - {tool: fs_read, args: [1]}\n---\n"
        )


def test_parse_rejects_bad_triggers() -> None:
    with pytest.raises(SkillError, match="triggers must be"):
        parse("---\nname: x\ndescription: d\nversion: 1\ntriggers: standup\n---\n")
    with pytest.raises(SkillError, match="triggers must be"):
        parse("---\nname: x\ndescription: d\nversion: 1\ntriggers: ['']\n---\n")


def test_parse_rejects_missing_fences() -> None:
    with pytest.raises(SkillError, match="must start with"):
        parse("name: x\n")
    with pytest.raises(SkillError, match="missing its closing"):
        parse("---\nname: x\n")


def test_parse_rejects_broken_yaml() -> None:
    with pytest.raises(SkillError, match="invalid SKILL.md frontmatter"):
        parse("---\nname: [unclosed\ndescription: d\nversion: 1\n---\n")


def test_parse_rejects_duplicate_top_level_keys() -> None:
    with pytest.raises(SkillError, match="duplicate"):
        parse("---\nname: x\nname: y\ndescription: d\nversion: 1\n---\n")


def test_parse_rejects_duplicate_nested_keys() -> None:
    with pytest.raises(SkillError, match="duplicate"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "inputs:\n  n: {type: string}\n  n: {type: number}\n---\n"
        )


def test_parse_still_allows_anchors_without_duplicates() -> None:
    skill = parse(
        "---\nname: x\ndescription: d\nversion: 1\n"
        "inputs:\n  a: &s {type: string}\n  b: *s\n---\n"
    )
    assert set(skill.inputs) == {"a", "b"}


def test_n7_merge_override_in_inputs_is_accepted() -> None:
    skill = parse(
        "---\nname: x\ndescription: d\nversion: 1\n"
        "inputs:\n"
        "  a: &s {type: string}\n"
        "  b:\n"
        "    <<: *s\n"
        "    type: number\n"
        "---\n"
    )
    assert skill.inputs["b"].type == "number"
    assert skill.inputs["b"].default is None


def test_n7_merge_override_in_step_args_is_accepted() -> None:
    skill = parse(
        "---\nname: x\ndescription: d\nversion: 1\n"
        "steps:\n"
        "  - tool: fs_read\n"
        "    args: &a\n"
        "      path: x\n"
        "  - tool: fs_read\n"
        "    args:\n"
        "      <<: *a\n"
        "      path: y\n"
        "---\n"
    )
    assert skill.steps[1].args == {"path": "y"}


def test_n7_real_duplicate_in_step_args_is_rejected() -> None:
    with pytest.raises(SkillError, match="duplicate"):
        parse(
            "---\nname: x\ndescription: d\nversion: 1\n"
            "steps:\n"
            "  - tool: fs_read\n"
            "    args:\n"
            "      path: a\n"
            "      path: b\n"
            "---\n"
        )


def test_substitute_fills_from_inputs_and_save_as() -> None:
    out = substitute(
        "from {{since}} got {{commits}} ({{count}})",
        {"since": "friday", "commits": "abc", "count": 3},
    )
    assert out == "from friday got abc (3)"


def test_substitute_renders_bool_json_style() -> None:
    assert substitute("{{a}}/{{b}}", {"a": True, "b": False}) == "true/false"


def test_substitute_walks_lists_and_dicts() -> None:
    out = substitute({"a": ["{{x}}", 1], "b": "{{y}}"}, {"x": "1", "y": "2"})
    assert out == {"a": ["1", 1], "b": "2"}


def test_substitute_rejects_unknown_name() -> None:
    with pytest.raises(SkillError, match=r"unknown placeholder '\{\{x\}\}'"):
        substitute("hello {{x}}", {})


def test_substitute_rejects_expressions_and_filters() -> None:
    for bad in ("{{x|upper}}", "{{a.b}}", "{{x + 1}}", "{{}}"):
        with pytest.raises(SkillError, match="placeholder"):
            substitute(bad, {"x": "1", "a": "2"})


def test_substitute_applies_quote_hook_to_values_only() -> None:
    out = substitute("run {{cmd}} now", {"cmd": "a b"}, quote=lambda s: f"'{s}'")
    assert out == "run 'a b' now"


def test_build_skill_validates_like_parse() -> None:
    skill = build_skill("hi", "Say hi.", "Hello.", triggers=["hi"])
    assert skill.name == "hi"
    with pytest.raises(SkillError, match="invalid skill name"):
        build_skill("Bad Name", "d", "b")
    with pytest.raises(SkillError, match="inputs must be an object"):
        build_skill("x", "d", "b", inputs=["nope"])
    with pytest.raises(SkillError, match="steps must be a list"):
        build_skill("x", "d", "b", steps={"tool": "fs_read"})
    with pytest.raises(SkillError, match="triggers must be a list"):
        build_skill("x", "d", "b", triggers="hi")
    with pytest.raises(SkillError, match="must be a string"):
        build_skill("x", "d", 42)


def test_validate_accepts_explicit_known_tools() -> None:
    skill = Skill(
        name="x",
        description="d",
        allowed_tools=["mine"],
        steps=[SkillStep(tool="mine")],
    )
    validate(skill, {"mine"})  # no raise


def test_only_safe_load_is_used() -> None:
    """Frontmatter loads through SafeLoader only (directly or via subclass)."""
    from pathlib import Path

    import atlas.skills.model as model

    text = Path(model.__file__).read_text(encoding="utf-8")
    assert "class _StrictLoader(yaml.SafeLoader)" in text
    for line in text.splitlines():
        if "yaml.load(" in line:
            assert "Loader=_StrictLoader" in line.replace(" ", ""), line
    assert "yaml.unsafe_load" not in text
    assert "yaml.full_load" not in text
