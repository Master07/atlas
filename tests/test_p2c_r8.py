"""R8: ANSI-C quoting is decoded; R9: the unknown-token reason is accurate."""

from __future__ import annotations

from pathlib import Path

import pytest

import atlas.tools  # noqa: F401  (registers tools)
from atlas.config import Settings
from atlas.safety.policy import _decode_ansi_c, decide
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
    settings.policy.shell_allowlist = ["echo", "cat", "cd", "sh", "bash"]
    return decide(
        get_tool("shell_run"),
        {"command": command, "cwd": str(settings.workspace)},
        settings,
    )


# --- R8: ANSI-C $'...' decoding -------------------------------------------


@pytest.mark.parametrize(
    "body, expected",
    [
        ("\\x4d", "M"),
        ("\\x4dEMORY", "MEMORY"),
        ("M\\105MORY", "MEMORY"),  # \105 = 'E'
        ("\\u004d", "M"),
        ("\\U0000004d", "M"),
        ("a\\tb", "a\tb"),
        ("\\q", "\\q"),
    ],
)
def test_decode_ansi_c(body: str, expected: str) -> None:
    assert _decode_ansi_c(body) == expected


def test_ansi_c_name_denies(bws: Settings) -> None:
    decision, reason = _decide(bws, "echo x > $'\\x4d'EMORY.md")
    assert decision == "deny", reason
    assert "protected" in reason.lower(), reason


def test_ansi_c_redirect_closed(bws: Settings) -> None:
    for command in (
        "echo x > $'MEMORY.md'",
        "sh -c \"echo x > $'\\x4d'EMORY.md\"",
    ):
        decision, reason = _decide(bws, command)
        assert decision == "deny", (command, reason)


def test_ansi_c_is_never_simple(
    bws: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    # ANSI-C quoting is a POSIX shell construct; pin the platform so the
    # simulated win32 char scan does not reinterpret it.
    monkeypatch.setenv("ATLAS_PLATFORM", "darwin")
    decision, reason = _decide(bws, "echo $'hi'")
    assert decision == "ask", reason
    assert "ANSI-C" in reason or "too complex" in reason, reason
