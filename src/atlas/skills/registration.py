"""Fresh model specifications for enabled reviewed tools; no global registration."""
from __future__ import annotations

from ..tools.base import Tool
from .store import SkillStore
from .model import SkillError


def learned_name(name: str) -> str:
    return 'learned_' + name.replace('-', '_')


def _agent_only(**args):
    return 'ERROR learned tools must run through the agent'


def enabled_tools(settings) -> list[Tool]:
    store = SkillStore(settings)
    out = []
    for summary in store.list_skills():
        if not summary.enabled or not summary.available or summary.error:
            continue
        try:
            skill = store.load(summary.name)
        except (SkillError, OSError):
            continue
        if skill.kind != 'tool':
            continue
        properties = {}
        required = []
        for name, spec in skill.inputs.items():
            value = {'type': spec.type}
            if spec.description:
                value['description'] = spec.description
            if spec.default is not None:
                value['default'] = spec.default
            else:
                required.append(name)
            properties[name] = value
        out.append(Tool(learned_name(skill.name), (skill.description + '\n' + skill.body)[:600],
                        {'type':'object', 'properties':properties, 'required':required,
                         'additionalProperties':False}, 'confirm', _agent_only))
    return out
