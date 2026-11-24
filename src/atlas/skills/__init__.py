"""Teachable skills (DESIGN_V2 §2, Phase 2a).

A skill is a ``SKILL.md`` file under ``<workspace>/skills/<name>/``: YAML
frontmatter (name, description, inputs, steps, …) plus a Markdown body that is
loaded into context when the skill runs. This package holds the data model,
the on-disk store and the step runner; the ``skill_*`` tools themselves live
in :mod:`atlas.tools.skills` and are dispatched by the agent loop so every
step still passes through the policy gate.
"""

from .model import (
    Skill,
    SkillError,
    SkillInput,
    SkillNotFound,
    SkillStep,
    build_skill,
    parse,
    render,
    substitute,
    validate,
    value_matches_type,
)

__all__ = [
    "Skill",
    "SkillError",
    "SkillInput",
    "SkillNotFound",
    "SkillStep",
    "build_skill",
    "parse",
    "render",
    "substitute",
    "validate",
    "value_matches_type",
]
