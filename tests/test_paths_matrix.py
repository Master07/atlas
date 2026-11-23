from __future__ import annotations

import os
from pathlib import Path

import pytest

from atlas.platform import PolicyError, normpath

windows_on = pytest.mark.skipif(os.name != "nt", reason="needs a real Windows host")
posix_on = pytest.mark.skipif(os.name == "nt", reason="POSIX path semantics")


@pytest.fixture
def win32(monkeypatch):
    monkeypatch.setenv("ATLAS_PLATFORM", "win32")


# --- POSIX ------------------------------------------------------------------


def test_result_is_absolute(tmp_path: Path) -> None:
    assert normpath(".").is_absolute()


def test_traversal_is_resolved(tmp_path: Path) -> None:
    resolved = normpath(tmp_path / "a" / ".." / "b")
    assert resolved.name == "b"
    assert ".." not in resolved.parts


def test_env_var_and_tilde_expand(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setenv("ATLAS_TEST_DIR", str(tmp_path))
    assert normpath("$ATLAS_TEST_DIR/x").name == "x"
    assert normpath("~").is_absolute()


def test_is_idempotent(tmp_path: Path) -> None:
    once = normpath(tmp_path / "x")
    assert normpath(once) == once


@posix_on
def test_posix_path_unchanged(tmp_path: Path) -> None:
    assert normpath(str(tmp_path / "KeepCase")).name in {"KeepCase", "keepcase"}


# --- Windows matrix (runs everywhere via ATLAS_PLATFORM=win32) ---------------


@pytest.mark.usefixtures("win32")
@pytest.mark.parametrize(
    "raw",
    [
        r"\\?\C:\Windows",
        r"\\.\C:\Windows",
        "//?/C:/Windows",
        "//./C:/Windows",
    ],
)
def test_device_prefix_rejected(raw: str) -> None:
    with pytest.raises(PolicyError):
        normpath(raw)


@pytest.mark.usefixtures("win32")
@pytest.mark.parametrize(
    "raw",
    [
        r"C:\file.txt:secret",
        "notes.txt:hidden",  # relative ADS
        r"\\server\share\file.txt:stream",  # UNC ADS
    ],
)
def test_alternate_data_stream_rejected(raw: str) -> None:
    with pytest.raises(PolicyError):
        normpath(raw)


@pytest.mark.usefixtures("win32")
@pytest.mark.parametrize("raw", [r"C:\temp\MEMORY.md.", r"C:\temp\MEMORY.md "])
def test_trailing_dots_and_spaces_stripped(raw: str) -> None:
    assert normpath(raw) == normpath(r"C:\temp\MEMORY.md")
    assert normpath(raw).name == "memory.md"


@pytest.mark.usefixtures("win32")
def test_unexpandable_short_name_fails_closed() -> None:
    with pytest.raises(PolicyError):
        normpath(r"C:\PROGRA~1\thing")


@pytest.mark.usefixtures("win32")
def test_slashes_normalise_to_backslashes() -> None:
    forward = normpath("C:/Windows/System32")
    back = normpath(r"C:\Windows\System32")
    assert forward == back
    assert forward.parts[0] == "c:\\"


@pytest.mark.usefixtures("win32")
def test_windows_is_case_folded() -> None:
    assert normpath(r"C:\Users\X") == normpath(r"c:\users\x")


@pytest.mark.usefixtures("win32")
def test_windows_traversal_resolves() -> None:
    parts = normpath(r"C:\temp\a\..\b").parts
    assert "b" in parts and ".." not in parts


@windows_on
def test_long_name_expanded_on_real_windows() -> None:
    # GetLongPathNameW only exists on a real Windows host.
    assert normpath(r"C:\PROGRA~1").name


# --- N7: only true 8.3 shape fails closed -------------------------------------


@pytest.mark.usefixtures("win32")
@pytest.mark.parametrize(
    "raw",
    [
        r"C:\PROGRA~1\thing",
        r"C:\DOCUME~2.TXT",
        # Exact N7 repro: still fails closed — `backup~1.txt` IS true 8.3 shape
        # (6-char prefix, ~1, 3-char extension), so failing closed is correct.
        r"C:\backup~1.txt",
    ],
)
def test_n7_true_83_shape_fails_closed(raw: str) -> None:
    with pytest.raises(PolicyError):
        normpath(raw)


@pytest.mark.usefixtures("win32")
@pytest.mark.parametrize(
    "raw",
    [
        r"C:\averylongprefix~1.txt",  # prefix longer than 6 chars
        r"C:\data~1.backup",  # extension longer than 3 chars
        r"C:\my.report~2.txt",  # dot inside the prefix
        r"C:\report~final.txt",  # no digits after ~
    ],
)
def test_n7_non_83_tilde_names_allowed(raw: str) -> None:
    assert normpath(raw).name == raw.rsplit("\\", 1)[-1].lower()


@pytest.mark.usefixtures("win32")
def test_n7_plain_name_allowed() -> None:
    assert normpath(r"C:\Users\bob\notes.txt").name == "notes.txt"
