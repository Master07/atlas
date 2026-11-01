from __future__ import annotations

from pathlib import Path

from atlas.logs import append_log


def test_append_log_writes_and_appends(tmp_path: Path) -> None:
    path = tmp_path / "app.log"
    append_log(path, "first", max_bytes=1000)
    append_log(path, "second", max_bytes=1000)
    assert path.read_text() == "first\nsecond\n"


def test_append_log_rotates_at_limit(tmp_path: Path) -> None:
    path = tmp_path / "app.log"
    append_log(path, "a" * 50, max_bytes=100)  # 51 bytes
    append_log(path, "b" * 50, max_bytes=100)  # 102 bytes
    assert path.read_text() == ("a" * 50) + "\n" + ("b" * 50) + "\n"

    append_log(path, "c" * 60, max_bytes=100)  # rotate, then write
    assert (tmp_path / "app.log.1").exists()
    assert path.read_text() == ("c" * 60) + "\n"
    assert (tmp_path / "app.log.1").read_text() == ("a" * 50) + "\n" + ("b" * 50) + "\n"


def test_append_log_creates_parent_dirs(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "dir" / "x.log"
    append_log(path, "hi")
    assert path.read_text() == "hi\n"
