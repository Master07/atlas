from __future__ import annotations

from pathlib import Path

from atlas.agent.prompts import build_system_prompt
from atlas.config import Settings
from atlas.tools import all_tools


def test_prompt_includes_workspace_and_grounding_rules(tmp_path: Path) -> None:
    prompt = build_system_prompt(Settings(workspace=tmp_path), all_tools())
    assert str(tmp_path) in prompt
    assert "absolute paths" in prompt.lower()
    assert "only claim you used a tool" in prompt.lower()
