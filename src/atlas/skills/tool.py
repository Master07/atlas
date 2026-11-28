"""Build and validate the three-file format; no generated code is executed."""
from __future__ import annotations

from .codecheck import check_code, normalize_source
from .manifest import parse_manifest
from .model import Skill, SkillError, build_skill, validate


def validate_tool(skill: Skill) -> None:
    problems = check_code(skill.code)
    try:
        if not isinstance(skill.manifest, str):
            raise SkillError('manifest must be text')
        parse_manifest(skill.manifest.encode('utf-8'))
    except (SkillError, UnicodeError) as exc:
        problems.append(str(exc) if isinstance(exc, SkillError) else 'manifest must be UTF-8 text')
    if problems:
        raise SkillError('\n'.join(problems))


def build_tool(name, description, inputs, code, manifest, when_to_use) -> Skill:
    skill = build_skill(name, description, when_to_use, inputs=inputs)
    skill.kind = 'tool'
    skill.code = code
    skill.manifest = manifest
    validate(skill)
    validate_tool(skill)
    skill.code = normalize_source(code)
    skill.manifest = normalize_source(manifest)
    return skill
