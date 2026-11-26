"""B3: Windows names — NTFS streams, 8.3 short names, rejected paths stay unknown."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.config import Settings
from atlas.platform.base import _expand_short_name
from atlas.safety.policy import (
    _matches_protected_name,
    _scan_shell_paths,
    _short_stem,
    _strip_ntfs_stream,
    _win83_protected_hit,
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


@pytest.fixture
def win32(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")


@pytest.fixture
def posix_rules(monkeypatch: pytest.MonkeyPatch) -> None:
    # These tests assert POSIX shell semantics; pin them so they hold
    # under a simulated platform and on a real Windows host.
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")


# --- _strip_ntfs_stream ---------------------------------------------------


@pytest.mark.parametrize(
    "token, expected",
    [
        ("MEMORY.md:secret", "MEMORY.md"),
        ("MEMORY.md:secret:$DATA", "MEMORY.md"),
        ("notes\\MEMORY.md:s", "notes\\MEMORY.md"),
        ("C:\\ws\\MEMORY.md:secret", "C:\\ws\\MEMORY.md"),
        ("C:MEMORY.md:secret", "C:MEMORY.md"),
        ("C:\\ws\\file.txt", "C:\\ws\\file.txt"),  # drive colon is not a stream
        ("C:", "C:"),
        ("\\\\server\\share\\a.txt:s", "\\\\server\\share\\a.txt"),
        ("plain", "plain"),
        (":foo", ""),
        # A colon in an earlier component must not amputate the rest.
        ("${PWD:-x}/../MEMORY.md", "${PWD/../MEMORY.md"),
        ("skills:sec\\a\\SKILL.md", "skills\\a\\SKILL.md"),
        ("C:\\d:f\\g", "C:\\d\\g"),
    ],
)
def test_strip_ntfs_stream(token: str, expected: str) -> None:
    assert _strip_ntfs_stream(token) == expected


# --- _short_stem ----------------------------------------------------------


@pytest.mark.parametrize(
    "component, expected",
    [
        ("MEMOR~1.MD", "MEMOR"),
        ("MEMORY~12", "MEMORY"),
        ("A~1", "A"),
        ("SOUL.m~1", "SOUL.m"),
        ("MEMOR~1foo", "MEMOR"),
        ("plain.txt", None),
        ("~1", None),  # needs 1+ chars before the ~
        ("ABCDEFG~1", None),  # 7 chars: not 8.3 shape
        ("no-tilde-9", None),
    ],
)
def test_short_stem(component: str, expected: str | None) -> None:
    assert _short_stem(component) == expected


# --- _win83_protected_hit -------------------------------------------------


_NAMES = {"MEMORY.md", "skills", "scope.txt"}


@pytest.mark.parametrize(
    "text, expected",
    [
        ("MEMOR~1.MD", "MEMOR~1.MD"),
        ("sub\\memory~2.md", "memory~2.md"),
        ("sub/MEMORY~1.MDXX", "MEMORY~1.MDXX"),
        ("FOO~1.TXT", None),
        ("report~2.txt", None),
        ("MEMORY.md", None),  # exact names are for the resolved-path check
        ("plain", None),
    ],
)
def test_win83_protected_hit(text: str, expected: str | None) -> None:
    assert _win83_protected_hit(text, _NAMES) == expected


# --- decide(): deny under win32 -------------------------------------------


@pytest.mark.parametrize(
    "command",
    [
        "cat MEMORY.md:secret",
        "echo x > MEMORY.md:notes",
        "echo x > MEMORY.md:secret:$DATA",
        "cat MEMOR~1.MD",
        "cat memory~1.md",  # case-insensitive stem match
        "echo x > MEMORY~1.MD",
        "cat notes\\MEMOR~1.MD",
        "cat SCOPE~1.TXT",
        "cat MEMOR~1.MDXX",  # normaliser accepts it; the 8.3 rule still denies
        "cat C:\\work\\MEMOR~1.MD",
        "sh -c 'cat MEMOR~1.MD'",  # nested inline script
    ],
)
def test_win32_names_deny(bws: Settings, win32: None, command: str) -> None:
    decision, reason = _decide(bws, command)
    assert decision == "deny", (command, reason)
    assert "protected" in reason.lower() or "short name" in reason.lower(), reason


# --- decide(): rejected but not protected → unknown (ask), not dropped ----


@pytest.mark.parametrize(
    "command",
    [
        "cat notes.txt:secret",
        "echo x > out.txt:stream",
        "cat FOO~1.TXT",
    ],
)
def test_win32_rejected_paths_are_unknown(bws: Settings, win32: None, command: str) -> None:
    decision, reason = _decide(bws, command)
    assert decision == "ask", (command, reason)


@pytest.mark.parametrize(
    "command",
    [
        "cat notes.txt:secret",
        "cat FOO~1.TXT",
    ],
)
def test_scan_reports_rejected_as_unknown(
    bws: Settings, win32: None, command: str
) -> None:
    rejected = command.rsplit(" ", 1)[1]
    targets, unknown = _scan_shell_paths(command, str(bws.workspace))
    assert unknown == [rejected], (targets, unknown)
    assert all(target.name != rejected for target in targets)


# --- POSIX shells are unaffected -------------------------------------------


def test_posix_stream_suffix_is_a_plain_filename(
    bws: Settings, posix_rules: None
) -> None:
    # A colon is an ordinary filename character on POSIX: `MEMORY.md:secret`
    # is a distinct file, not a stream of MEMORY.md, so it stays allowed.
    decision, reason = _decide(bws, "cat MEMORY.md:secret")
    assert decision == "allow", reason


def test_posix_short_name_shape_is_a_plain_filename(
    bws: Settings, posix_rules: None
) -> None:
    # POSIX has no 8.3 short names, and since P2c.1 an interior `~` is only a
    # tilde prefix where the shell would expand it — so `MEMOR~1.MD` is an
    # ordinary filename, exactly like the stream-suffix case above.
    decision, reason = _decide(bws, "cat MEMOR~1.MD")
    assert decision == "allow", reason
    assert "tilde" not in reason.lower(), reason


def test_unknown_token_matcher_is_platform_gated() -> None:
    names = {"MEMORY.md"}
    assert _matches_protected_name("MEMORY.md:secret", names, True, win32=True)
    assert not _matches_protected_name("MEMORY.md:secret", names, True)
    assert _matches_protected_name("MEMOR~1.MD", names, True, win32=True)
    assert not _matches_protected_name("MEMOR~1.MD", names, True)


def test_stream_strip_keeps_later_components() -> None:
    # A colon from `${VAR:-default}` in an earlier component hid the
    # protected basename (`${PWD:-x}/../MEMORY.md` → `${PWD}`): deny.
    names = {"MEMORY.md", "skills", "SKILL.md"}
    assert _matches_protected_name("${PWD:-x}/../MEMORY.md", names, True, win32=True)
    assert _matches_protected_name("skills:sec\\a\\SKILL.md", names, True, win32=True)
    assert not _matches_protected_name("${PWD:-x}/../notes.md", names, True, win32=True)


def test_win32_variable_colon_keeps_protected_deny(
    bws: Settings, win32: None
) -> None:
    # Decide-level twin of the H4 unresolvable-cwd cases under win32 rules.
    for command in (
        "cd $X && echo x > ${PWD:-x}/../MEMORY.md",
        "cd $X && echo x > ${OLDPWD:-x}/MEMORY.md",
    ):
        decision, reason = _decide(bws, command)
        assert decision == "deny", (command, reason)
        assert "protected" in reason, reason


# --- GetLongPathNameW: lazy import, real-host resolution --------------------


@pytest.mark.skipif(sys.platform == "win32", reason="resolves on a real Windows host")
def test_expand_short_name_is_noop_off_windows() -> None:
    assert _expand_short_name("C:\\PROGRA~1\\x") == "C:\\PROGRA~1\\x"


def test_ctypes_import_is_lazy() -> None:
    import atlas.platform.base as base

    assert base.__file__ is not None
    source = Path(base.__file__).read_text(encoding="utf-8")
    assert "GetLongPathNameW" in source
    tree = ast.parse(source)
    for node in tree.body:
        if isinstance(node, ast.Import):
            assert all(
                (alias.name or "").split(".")[0] != "ctypes" for alias in node.names
            ), "ctypes must be imported lazily, inside the function"
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] != "ctypes", (
                "ctypes must be imported lazily, inside the function"
            )


# --- R3: trailing dots and spaces per Windows path component ---------------


@pytest.mark.parametrize(
    "command",
    [
        "echo x > MEMORY.md.",
        'echo x > "MEMORY.md "',
        "cat MEMORY.md.",
        "echo x > skills.",
        'echo x > "skills "',
        "echo x > MEMORY.md...",
    ],
)
def test_win32_trailing_dot_or_space_denies(
    bws: Settings, win32: None, command: str
) -> None:
    decision, reason = _decide(bws, command)
    assert decision == "deny", (command, reason)
    assert "protected" in reason.lower() or "outside allowed roots" in reason, reason


@pytest.mark.parametrize(
    "command",
    [
        "echo x > C:\\ws\\MEMORY.md.",
        'echo x > "C:\\ws\\MEMORY.md "',
        "echo x > \\\\?\\C:\\ws\\MEMORY.md.",
        "echo x > \\\\?\\C:\\ws\\MEMORY.md ",
    ],
)
def test_win32_absolute_trailing_forms_deny(
    bws: Settings, win32: None, command: str
) -> None:
    decision, reason = _decide(bws, command)
    assert decision == "deny", (command, reason)


def test_win32_unresolved_workspace_form_still_denies(
    tmp_path: Path, win32: None
) -> None:
    # The workspace reached through a symlink is not pre-resolved; protected
    # paths and the resolved cwd/roots must still agree (R3).
    real = tmp_path / "real"
    (real / "ws").mkdir(parents=True)
    (real / "ws" / "MEMORY.md").write_text("m", encoding="utf-8")
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    ws = link / "ws"
    settings = Settings(workspace=ws, state_dir=tmp_path / "st")
    settings.policy.mode = "full-auto"
    settings.policy.include_cwd = False
    settings.policy.allow_roots = [ws]
    settings.policy.shell_allowlist = ["echo", "cat"]
    for command in ("echo x > MEMORY.md.", "echo x > MEMORY.md"):
        decision, reason = decide(
            get_tool("shell_run"),
            {"command": command, "cwd": str(ws)},
            settings,
        )
        assert decision == "deny", (command, reason)


def test_matches_protected_name_strips_trailing_dot_space() -> None:
    names = {"MEMORY.md", "skills"}
    for token in ("MEMORY.md.", "MEMORY.md ", "sub\\MEMORY.md.", "skills."):
        assert _matches_protected_name(token, names, True, win32=True)
