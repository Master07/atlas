from __future__ import annotations

from pathlib import Path

import atlas.tools.files as files  # noqa: F401
from atlas.tools import get_tool


def test_write_then_read(tmp_path: Path) -> None:
    target = tmp_path / "a.txt"
    out = get_tool("fs_write").func(str(target), "hello")
    assert "wrote" in out
    assert get_tool("fs_read").func(str(target)) == "hello"


def test_write_refuses_overwrite_by_default(tmp_path: Path) -> None:
    target = tmp_path / "a.txt"
    target.write_text("original")
    out = get_tool("fs_write").func(str(target), "new")
    assert "already exists" in out
    assert target.read_text() == "original"


def test_write_overwrites_when_asked(tmp_path: Path) -> None:
    target = tmp_path / "a.txt"
    target.write_text("original")
    get_tool("fs_write").func(str(target), "new", overwrite=True)
    assert target.read_text() == "new"


def test_list_shows_entries(tmp_path: Path) -> None:
    (tmp_path / "sub").mkdir()
    (tmp_path / "file.txt").write_text("x")
    out = get_tool("fs_list").func(str(tmp_path))
    assert "sub/" in out
    assert "file.txt" in out


def test_search_finds_by_glob(tmp_path: Path) -> None:
    (tmp_path / "one.py").write_text("x")
    (tmp_path / "two.txt").write_text("x")
    out = get_tool("fs_search").func("*.py", str(tmp_path))
    assert "one.py" in out
    assert "two.txt" not in out


def test_delete_uses_platform_trash(tmp_path: Path, monkeypatch) -> None:
    target = tmp_path / "doomed.txt"
    target.write_text("bye")
    calls: list[Path] = []

    class _Platform:
        def trash(self, path: Path) -> str:
            calls.append(path)
            path.unlink()
            return f"moved {path} to Trash"

    monkeypatch.setattr(files.platform, "current", lambda: _Platform())
    out = get_tool("fs_delete").func(str(target))
    assert "Trash" in out
    assert not target.exists()
    assert calls == [target]


def test_delete_missing_file_errors(tmp_path: Path) -> None:
    out = get_tool("fs_delete").func(str(tmp_path / "nope.txt"))
    assert "no such path" in out
