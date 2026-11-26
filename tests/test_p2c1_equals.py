"""zsh EQUALS is enabled by default, including on non-mac policy hosts."""
import pytest
import atlas.tools  # noqa: F401
from atlas.config import Settings
from atlas.safety.policy import decide
from atlas.tools import get_tool


@pytest.mark.parametrize("platform", ["darwin", "linux", "win32"])
@pytest.mark.parametrize("command, expected", [
    ("echo PWN > =safecmd", "ask"),
    ("echo PWN >=safecmd", "ask"),
    ("cp a =safecmd", "ask"),
    ("echo =safecmd", "ask"),
    ("=safecmd", "ask"),
    ("echo a=b", "allow"),
    ("git log --format=%h", "allow"),
    ("env A=1 echo", "allow"),
    ("echo '=x'", "allow"),
    ('echo "=x"', "allow"),
    ('[ "$a" = b ]', "ask"),
])
def test_equals_word_decide(tmp_path, monkeypatch, platform, command, expected):
    monkeypatch.setenv("ATLAS_PLATFORM", platform)
    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    settings.workspace.mkdir()
    settings.policy.mode = "full-auto"
    settings.policy.shell_allowlist = ["echo", "cp", "git", "env", "[", "safecmd", "=safecmd"]
    verdict, reason = decide(get_tool("shell_run"),
                             {"command": command, "cwd": str(settings.workspace)}, settings)
    assert verdict == expected, reason
