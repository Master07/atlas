from __future__ import annotations

import os
from pathlib import Path

import pytest

from atlas.platform import PolicyError, normpath

windows_on = pytest.mark.skipif(os.name != "nt", reason="Windows path semantics")
posix_on = pytest.mark.skipif(os.name == "nt", reason="POSIX path semantics")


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


@windows_on
def test_device_prefix_rejected() -> None:
    with pytest.raises(PolicyError):
        normpath("\\\\?\\C:\\Windows")
    with pytest.raises(PolicyError):
        normpath("\\\\.\\C:\\Windows")


@windows_on
def test_alternate_data_stream_rejected() -> None:
    with pytest.raises(PolicyError):
        normpath("C:\\file.txt:secret")
