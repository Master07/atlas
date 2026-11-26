"""B2: brace expansion, backslash escapes, backslash-first words."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.config import Settings
from atlas.safety.policy import (
    _expand_braces,
    _unescape_word,
    decide,
)
from atlas.tools import get_tool


@pytest.fixture
def bws(tmp_path: Path) -> Settings:
    ws = (tmp_path / "ws").resolve()
    (ws / "notes").mkdir(parents=True)
    (ws / "MEMORY.md").write_text("m", encoding="utf-8")
    (ws / "README.md").write_text("r", encoding="utf-8")
    return Settings(workspace=ws, state_dir=tmp_path / "st")


@pytest.fixture
def posix_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    # Backslash escapes and brace expansion are POSIX shell semantics;
    # pin them so they hold under a simulated platform and on Windows.
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")


def _decide(settings: Settings, command: str) -> tuple[str, str]:
    settings.policy.mode = "full-auto"
    settings.policy.shell_allowlist = [
        "echo", "cat", "cd", "tee", "rm", "sh", "bash",
    ]
    return decide(
        get_tool("shell_run"),
        {"command": command, "cwd": str(settings.workspace)},
        settings,
    )


# --- _expand_braces ------------------------------------------------------


@pytest.mark.parametrize(
    "word, expected",
    [
        ("plain", ["plain"]),
        ("{a,b}", ["a", "b"]),
        ("x{a,b}y", ["xay", "xby"]),
        ("{a,}", ["a", ""]),
        ("{1..3}", ["1", "2", "3"]),
        ("file{1..3}", ["file1", "file2", "file3"]),
        ("{3..1}", ["3", "2", "1"]),
        ("{5..5}", ["5"]),
        ("{-2..0}", ["-2", "-1", "0"]),
        ("{a..c}", ["a", "b", "c"]),
        ("{c..a}", ["c", "b", "a"]),
        ("{1..10..3}", ["1", "4", "7", "10"]),
        ("a{b,c{d,e}}f", ["abf", "acdf", "acef"]),
        ("{a{b,c}", ["{ab", "{ac"]),
        ("a{b,c}d{e,f}g", ["abdeg", "abdfg", "acdeg", "acdfg"]),
        # Literal in bash, literal here.
        ("{}", ["{}"]),
        ("{a}", ["{a}"]),
        ("a{b}c", ["a{b}c"]),
        ("{a..3}", ["{a..3}"]),
        ("{1..c}", ["{1..c}"]),
        ("{1..3..0}", ["{1..3..0}"]),
        ("${x}{a,b}", ["${x}a", "${x}b"]),
        ("x\\{a,b\\}y", ["x\\{a,b\\}y"]),
    ],
)
def test_expand_braces(word: str, expected: list[str]) -> None:
    assert _expand_braces(word) == expected


def test_expand_braces_padding_covers_old_and_new_bash() -> None:
    # Modern bash/zsh pad (`01`); bash 3.2 strips (`1`). Emit both.
    assert _expand_braces("{01..03}") == ["01", "1", "02", "2", "03", "3"]


def test_expand_braces_bound() -> None:
    assert _expand_braces("{1..64}") is not None
    assert len(_expand_braces("{1..64}") or []) == 64
    assert _expand_braces("{1..65}") is None
    assert _expand_braces("{1..1000000}") is None
    assert _expand_braces("{a,b}{c,d}{e,f}{g,h}{i,j}{k,l}{m,n}") is None  # 128


def test_unescape_word() -> None:
    assert _unescape_word("M\\EMORY.md") == "MEMORY.md"
    assert _unescape_word("plain") == "plain"
    assert _unescape_word("a\\") == "a\\"  # trailing backslash stays


# --- decide() ------------------------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cat {MEMORY.md,README.md}",
        "echo hi | tee M{EMORY.md,other}",
        "cat MEMOR{Y..Z}.md",
        "{rm,xx} -rf /",
    ],
)
def test_braces_and_escapes_deny(bws: Settings, command: str) -> None:
    decision, reason = _decide(bws, command)
    assert decision == "deny", (command, reason)


@pytest.mark.parametrize(
    "command",
    [
        "cat M\\EMORY.md",
        "echo x > MEMOR\\Y.md",
    ],
)
def test_backslash_escapes_deny_on_posix(
    bws: Settings, posix_rules: None, command: str
) -> None:
    # On win32 a backslash separates, so these are plain (harmless) paths.
    decision, reason = _decide(bws, command)
    assert decision == "deny", (command, reason)


@pytest.mark.parametrize(
    "command",
    [
        "echo {1..100}",  # over the 64-result bound: unknown
        "\\echo hi",  # backslash-first word: not simple
        "cd notes/{a,b} && echo hi",  # several words where cd takes one
        "echo x > \\out.txt",  # a redirect target is a command word too
    ],
)
def test_braces_and_escapes_ask(bws: Settings, command: str) -> None:
    decision, reason = _decide(bws, command)
    if os.name == "nt" and command == "echo x > \\out.txt":
        # On a real Windows host `\out.txt` is the drive root, outside the
        # allowed roots, so B4 denies it: stricter than ask, never allow.
        assert decision == "deny", (command, reason)
        return
    assert decision == "ask", (command, reason)


@pytest.mark.parametrize(
    "command",
    [
        "echo {1..3}",
        "echo {1..64}",  # exactly at the bound
        "echo {a,b}",
        "echo {1}",
        "cat README.md",
        "cat {a,b}MEMORY.md",  # expansions are not protected paths
        "echo foo\\;bar",  # mid-word escape, harmless after unescaping
    ],
)
def test_harmless_braces_and_escapes_allow(
    bws: Settings, posix_rules: None, command: str
) -> None:
    decision, reason = _decide(bws, command)
    assert decision == "allow", (command, reason)


def test_escaped_cd_target_is_unknown(bws: Settings) -> None:
    # `cd M\Y` and `cd "M\Y"` resolve differently; quote context is gone.
    decision, _ = _decide(bws, "cd notes\\sub && echo hi")
    assert decision == "ask"


def test_escaped_protected_name_denies_while_cwd_unknown(
    bws: Settings, posix_rules: None
) -> None:
    decision, reason = _decide(bws, "cd $X && cat M\\EMORY.md")
    assert decision == "deny", reason
    assert "protected" in reason, reason


def test_win32_backslash_is_a_separator(
    bws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    # On win32 a backslash separates, so `M\EMORY.md` is `M/EMORY.md` and
    # unescaping must not rewrite it (B2 unescapes POSIX shells only).
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    decision, reason = _decide(bws, "cat M\\EMORY.md")
    assert decision == "allow", reason


def test_win32_leading_backslash_is_not_simple(
    bws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")
    decision, _ = _decide(bws, "cat \\\\server\\share")
    assert decision == "ask"
