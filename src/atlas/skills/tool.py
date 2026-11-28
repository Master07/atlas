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


SAFETY_REVIEW = (
    "You are the safety check. Atlas blocks risky Python features and keeps the tool to this list, but "
    "that is not a sandbox. Read the code before you save it."
)


def proposal_preview(skill: Skill, current: Skill | None) -> str:
    """Plain review text; callers redact before displaying on any surface."""
    import difflib

    permissions = parse_manifest(skill.manifest.encode('utf-8'))
    lines = []
    labels = [('hosts', 'Websites and devices'), ('read_paths', 'Files it can read'),
              ('write_paths', 'Files it can write'), ('programs', 'Programs')]
    for key, label in labels:
        lines.append(f"{label}: {', '.join(permissions[key]) or 'none'}")
    lines.append(SAFETY_REVIEW)
    code = normalize_source(skill.code)
    if current is not None:
        code = '\n'.join(difflib.unified_diff(
            normalize_source(current.code).splitlines(), code.splitlines(),
            fromfile=f'{skill.name}/tool.py (current)',
            tofile=f'{skill.name}/tool.py v{skill.version}', lineterm='',
        )) or code
    lines.append(code)
    lines.append("Atlas's summary (written by the model, not the permissions)")
    lines.append(skill.description)
    return '\n\n'.join(lines)
