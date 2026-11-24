"""F7: a corrupt skills.json fails closed instead of re-enabling skills."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

import atlas.tools  # noqa: F401  (registers tools for name validation)
from atlas import cli
from atlas.config import load_settings
from atlas.skills.model import build_skill
from atlas.skills.store import SkillStore


def _isolate(monkeypatch, tmp_path: Path) -> tuple[Path, Path]:
    """Point every config/state/home dir at tmp_path; never the real ones."""
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("APPDATA", str(home / "appdata"))
    monkeypatch.setenv("LOCALAPPDATA", str(home / "localappdata"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / ".local" / "state"))
    monkeypatch.setenv("XDG_DATA_HOME", str(home / ".local" / "share"))
    ws, st = tmp_path / "ws", tmp_path / "st"
    config = tmp_path / "config.toml"
    config.write_text(
        f'workspace = "{ws.as_posix()}"\nstate_dir = "{st.as_posix()}"\n',
        encoding="utf-8",
    )
    monkeypatch.setenv("ATLAS_CONFIG", str(config))
    return ws, st


def _corrupt(store: SkillStore, payload: bytes = b"{oops, not json") -> Path:
    path = store.state_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    return path


def test_corrupt_state_disables_every_skill(tmp_path: Path) -> None:
    from atlas.config import Settings

    settings = Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "st")
    store = SkillStore(settings)
    store.save(build_skill("demo", "Demo.", "Do it.", triggers=["go"]))
    store.set_enabled("demo", False)
    assert store.is_enabled("demo") is False

    _corrupt(store)
    assert store.is_enabled("demo") is False
    assert store.is_enabled("never-saved") is False
    assert store.state_error() is not None
    assert "corrupt" in store.state_error()
    (summary,) = store.list_skills()
    assert summary.enabled is False
    assert store.match_trigger("go") is None


@pytest.mark.parametrize(
    "payload",
    [b"[1, 2]", b'"just a string"', b'{"disabled": true}', b'{"disabled": []}'],
)
def test_misshapen_state_is_corrupt(tmp_path: Path, payload: bytes) -> None:
    from atlas.config import Settings

    store = SkillStore(Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "st"))
    _corrupt(store, payload)
    assert store.is_enabled("demo") is False
    assert store.state_error() is not None


def test_missing_state_is_not_corrupt(tmp_path: Path) -> None:
    from atlas.config import Settings

    store = SkillStore(Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "st"))
    assert store.state_error() is None
    assert store.is_enabled("demo") is True


def test_set_enabled_quarantines_corrupt_file(tmp_path: Path) -> None:
    from atlas.config import Settings

    store = SkillStore(Settings(workspace=tmp_path / "ws", state_dir=tmp_path / "st"))
    store.save(build_skill("demo", "Demo.", "Do it."))
    store.set_enabled("demo", False)
    path = _corrupt(store)
    assert store.is_enabled("demo") is False

    store.set_enabled("demo", True)
    assert store.state_error() is None
    assert store.is_enabled("demo") is True
    quarantined = sorted(path.parent.glob("skills.json.corrupt-*"))
    assert len(quarantined) == 1
    assert quarantined[0].read_bytes() == b"{oops, not json"
    assert path.read_text(encoding="utf-8")  # fresh state, not a silent overwrite


def test_skills_list_reports_corrupt_state(monkeypatch, tmp_path: Path) -> None:
    _isolate(monkeypatch, tmp_path)
    store = SkillStore(load_settings())
    store.save(build_skill("demo", "Demo.", "Do it."))
    _corrupt(store)
    result = CliRunner().invoke(cli.app, ["skills", "list"])
    assert result.exit_code == 0, result.output
    assert "corrupt skills.json" in result.output.lower()


def test_doctor_reports_corrupt_state(monkeypatch, tmp_path: Path) -> None:
    import httpx

    _isolate(monkeypatch, tmp_path)
    store = SkillStore(load_settings())
    store.save(build_skill("demo", "Demo.", "Do it."))
    _corrupt(store)

    def no_ollama(*_a, **_k):
        raise httpx.ConnectError("offline in tests")

    monkeypatch.setattr(cli.httpx, "get", no_ollama)
    result = CliRunner().invoke(cli.app, ["doctor"])
    assert result.exit_code == 0, result.output
    assert "corrupt skills.json" in result.output.lower()
