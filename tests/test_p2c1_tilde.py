"""P2c.1: tilde expansion only where bash/dash actually expand it."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.config import Settings
from atlas.platform import effective_platform
from atlas.safety.policy import (
    _cwd_ref_unresolvable,
    _shell_is_simple,
    decide,
)
from atlas.tools import get_tool

# bash and dash expand a tilde only at the start of a word, and — in an
# assignment value — after the `=` and after each `:`. Everywhere else `~` is
# a literal character, so `HEAD~1` no longer makes a command "complex".
MUST_BE_SIMPLE = [
    "git diff HEAD~1",
    "git log main~3..HEAD",
    "git show HEAD~2:src/x.py",
    "git rebase -i HEAD~4",
    "git checkout v1.0~1",
]

MUST_STAY_NOT_SIMPLE = [
    "echo ~+/x",
    "cd ~-",
    "cat ~1/x",
    "ls ~+2",
    "x=~+/MEMORY.md",
    "PATH=/bin:~-/x",
    "echo a b ~-",
]


@pytest.fixture(autouse=True)
def posix_tilde_rules(monkeypatch) -> None:
    # This brief specifies bash/dash expansion, independently of host/override.
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")


@pytest.fixture
def tws(tmp_path: Path) -> Settings:
    ws = (tmp_path / "ws").resolve()
    ws.mkdir(parents=True)
    return Settings(workspace=ws, state_dir=tmp_path / "st")


def _decide(settings: Settings, command: str) -> tuple[str, str]:
    settings.policy.mode = "full-auto"
    settings.policy.shell_allowlist = ["git", "echo", "cat", "ls", "cd", "cp", "sort", "printf"]
    return decide(
        get_tool("shell_run"),
        {"command": command, "cwd": str(settings.workspace)},
        settings,
    )


@pytest.mark.parametrize("command", MUST_BE_SIMPLE)
def test_tilde_outside_expansion_is_simple(command: str) -> None:
    assert _shell_is_simple(command, effective_platform()) is None


@pytest.mark.parametrize("command", MUST_STAY_NOT_SIMPLE)
def test_tilde_expansion_positions_are_not_simple(command: str) -> None:
    assert _shell_is_simple(command, effective_platform()) == "tilde expansion"


@pytest.mark.parametrize("command", MUST_BE_SIMPLE)
def test_decide_does_not_ask_because_of_tilde(tws: Settings, command: str) -> None:
    decision, reason = _decide(tws, command)
    assert "tilde" not in reason.lower(), reason
    assert decision == "allow"


@pytest.mark.parametrize("command", MUST_STAY_NOT_SIMPLE)
def test_decide_still_asks_for_real_expansion(tws: Settings, command: str) -> None:
    # A real expansion position is never auto-approved. An assignment-only
    # command can also trip the allowlist first ("no program"), which is at
    # least as strict, so only the verdict is asserted here.
    decision, reason = _decide(tws, command)
    assert decision in ("ask", "deny"), reason


def test_cwd_tilde_index_is_position_aware() -> None:
    # Directory-stack indices expand only in tilde positions.
    assert _cwd_ref_unresolvable("~+2") is True
    assert _cwd_ref_unresolvable("~-3") is True
    assert _cwd_ref_unresolvable("~1") is True
    assert _cwd_ref_unresolvable("x=~+2/p") is True
    assert _cwd_ref_unresolvable("PATH=/bin:~-2/x") is True
    # Literal `~` inside a filename.
    assert _cwd_ref_unresolvable("HEAD~1") is False
    assert _cwd_ref_unresolvable("main~3") is False
    assert _cwd_ref_unresolvable("HEAD~2:src/x.py") is False
    assert _cwd_ref_unresolvable("v1.0~1") is False


@pytest.mark.parametrize("command", ["echo '~+'", 'echo "~-"'])
def test_quoted_tildes_are_literal(tws: Settings, command: str) -> None:
    assert _shell_is_simple(command, "darwin") is None
    # Bare ~+ is resolvable after tokenization; unknown ~- stays stricter (ask),
    # which the brief permits even though quoted tildes are literal in the shell.
    assert _decide(tws, command)[0] == ("allow" if command == "echo '~+'" else "ask")


def test_escaped_tilde_does_not_trigger_expansion_guard() -> None:
    # The existing backslash rule may remain stricter, independently of tilde.
    assert "tilde" not in (_shell_is_simple(r"echo \~1", "darwin") or "")


@pytest.mark.parametrize(("command", "expected"), [
    ("echo x > ~+/../OUT/a", "deny"),
    ("cp README.md ~+/../OUT/", "deny"),
    ("echo x > ~+/notes/a", "ask"),
    ("cd notes && echo x > ~-/MEMORY.md", "deny"),
    ("echo x > ~+2/a", "ask"),
])
def test_bare_cwd_tildes_resolve_before_shell_guard(tws, command, expected):
    (tws.workspace / "notes").mkdir()
    (tws.workspace / "README.md").write_text("readme")
    verdict, reason = _decide(tws, command)
    if os.name == "nt" and verdict == "deny":
        # These tests simulate darwin. On a real Windows host that mixes POSIX
        # rules with Windows paths and can only come out stricter; deny is
        # fine there, a looser verdict never is.
        return
    assert verdict == expected, reason


@pytest.mark.parametrize("command", [
    "git --git-dir=~-/.git status",
    "echo --opt=~-/x",
    "sort -o=~-/p README.md",
    "echo --opt=~/x",
    "echo --opt=~+/x",
    "echo --opt=~2/x",
])
def test_any_equals_is_a_tilde_expansion_site(tws, command):
    verdict, reason = _decide(tws, command)
    if os.name == "nt" and verdict == "deny":
        return  # stricter on a real Windows host; see the test above
    assert verdict == "ask", reason


@pytest.mark.parametrize("command, expected", [
    ("printf %s --opt=a:~-", "ask"),
    ("printf %s --opt=a:b:~+/x", "ask"),
    ("printf %s --opt=a:~/x", "ask"),
    ("echo --opt=a:~-", "ask"),
    ("echo --opt=a:b:~+/x", "ask"),
    ("git show HEAD~2:src/x.py", "allow"),
    ("echo a:~-/l", "allow"),
])
def test_colon_after_any_equals(tws, command, expected):
    assert _decide(tws, command)[0] == expected
