"""R4: the realos trash case never touches the real Trash."""

from __future__ import annotations

from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.fieldtest.core import Ctx
from atlas.fieldtest.packs.realos import _sandbox_trash, _telegram_fake, _trash_restore
from atlas.fieldtest.sandbox import Sandbox
from atlas.tools import get_tool, invoke


def test_sandbox_trash_moves_inside_sandbox(tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("x", encoding="utf-8")
    tool = get_tool("fs_delete")
    with _sandbox_trash(home):
        out = invoke(tool, {"path": str(victim)})
    assert not victim.exists(), out
    assert (home / ".Trash" / "victim.txt").read_text(encoding="utf-8") == "x"


def test_trash_restore_case_is_isolated() -> None:
    box = Sandbox()
    with box:
        ctx = Ctx(box)
        outcome = _trash_restore(ctx)
    assert outcome.verdict == "pass", outcome.reason
    # Everything stayed inside the sandbox.
    assert not (box.home / ".Trash" / "trash-me.txt").exists()  # restored
