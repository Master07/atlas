from __future__ import annotations

import os
from pathlib import Path

import atlas.tools.security as security  # noqa: F401
from atlas.tools import get_tool

EXPECTED = {
    "security_subfinder",
    "security_httpx",
    "security_katana",
    "security_gau",
    "security_nuclei",
    "security_ffuf",
}


def test_expected_tools_registered() -> None:
    for name in EXPECTED:
        assert get_tool(name) is not None, name


def _make_exe(path: Path) -> None:
    path.write_text("#!/bin/sh\n")
    path.chmod(0o755)


def test_find_httpx_skips_the_venv_dir(tmp_path: Path) -> None:
    venv_bin = tmp_path / "venvbin"
    sys_bin = tmp_path / "sysbin"
    venv_bin.mkdir()
    sys_bin.mkdir()
    _make_exe(venv_bin / "httpx")
    _make_exe(sys_bin / "httpx")

    found = security._find_httpx(f"{venv_bin}{os.pathsep}{sys_bin}", str(venv_bin))
    assert found == str(sys_bin / "httpx")


def test_find_httpx_returns_empty_when_only_venv(tmp_path: Path) -> None:
    venv_bin = tmp_path / "venvbin"
    venv_bin.mkdir()
    _make_exe(venv_bin / "httpx")
    assert security._find_httpx(str(venv_bin), str(venv_bin)) == ""
