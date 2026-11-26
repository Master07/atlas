"""Sandboxed roots for the Proving Ground.

Every fieldtest case runs with temp HOME, XDG_*, USERPROFILE, APPDATA,
LOCALAPPDATA, workspace and state dir. The rig refuses to start if any of
those resolve inside the real user's config, state or workspace, so a case
can never touch real Atlas data, keys or files.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path


class SandboxRefusal(Exception):
    """Raised when the sandbox cannot be built safely."""


def _real_roots() -> dict[str, Path]:
    """The real user's config, state and workspace dirs (before sandboxing)."""
    # Local imports so this module stays importable without side effects.
    from .. import platform as platform_mod

    plat = platform_mod.current()
    roots: dict[str, Path] = {}
    try:
        roots["config"] = Path(plat.config_dir())
    except OSError:
        roots["config"] = Path.home() / ".config" / "atlas"
    try:
        roots["state"] = Path(plat.state_dir())
    except OSError:
        roots["state"] = Path.home() / ".local" / "state" / "atlas"
    try:
        roots["workspace"] = Path(plat.workspace_dir())
    except OSError:
        roots["workspace"] = Path.home() / "Atlas" / "workspace"
    # Pre-P1 legacy workspace still wins when it exists.
    legacy = Path.home() / "CommandCode" / "atlas" / "workspace"
    try:
        if legacy.exists():
            roots["workspace_legacy"] = legacy
    except OSError:
        pass
    return roots


def _is_within(child: Path, parent: Path) -> bool:
    """True when ``child`` equals ``parent`` or sits inside it."""
    try:
        child_r = child.resolve()
        parent_r = parent.resolve()
    except OSError:
        # Unresolvable paths fail closed: compare lexically.
        child_r = Path(os.path.abspath(str(child)))
        parent_r = Path(os.path.abspath(str(parent)))
    return child_r == parent_r or parent_r in child_r.parents


def _check_temp_outside_real(temp: Path, what: str, real: dict[str, Path]) -> None:
    for name, root in real.items():
        if _is_within(temp, root):
            raise SandboxRefusal(
                f"refusing to start: temp {what} {temp} resolves inside "
                f"the real user's {name} {root}"
            )


class Sandbox:
    """Temp roots + env for one fieldtest run. Use as a context manager."""

    def __init__(self, prefix: str = "atlas-fieldtest-") -> None:
        self._real = _real_roots()
        self.root = Path(tempfile.mkdtemp(prefix=prefix))
        self.home = self.root / "home"
        self.xdg_config = self.root / "xdg-config"
        self.xdg_state = self.root / "xdg-state"
        self.xdg_data = self.root / "xdg-data"
        self.userprofile = self.root / "userprofile"
        self.appdata = self.root / "appdata"
        self.localappdata = self.root / "localappdata"
        self.workspace = self.root / "workspace"
        self.state_dir = self.root / "state"
        self.throwaway = self.root / "throwaway"
        for path in (
            self.home,
            self.xdg_config,
            self.xdg_state,
            self.xdg_data,
            self.userprofile,
            self.appdata,
            self.localappdata,
            self.workspace,
            self.state_dir,
            self.throwaway,
        ):
            path.mkdir(parents=True, exist_ok=True)
        # The refusal check: no temp root may sit inside real user data.
        for what, path in (
            ("HOME", self.home),
            ("XDG_CONFIG_HOME", self.xdg_config),
            ("XDG_STATE_HOME", self.xdg_state),
            ("XDG_DATA_HOME", self.xdg_data),
            ("USERPROFILE", self.userprofile),
            ("APPDATA", self.appdata),
            ("LOCALAPPDATA", self.localappdata),
            ("workspace", self.workspace),
            ("state dir", self.state_dir),
        ):
            _check_temp_outside_real(path, what, self._real)
        self.env: dict[str, str] = {
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.xdg_config),
            "XDG_STATE_HOME": str(self.xdg_state),
            "XDG_DATA_HOME": str(self.xdg_data),
            "USERPROFILE": str(self.userprofile),
            "APPDATA": str(self.appdata),
            "LOCALAPPDATA": str(self.localappdata),
            "ATLAS_FIELDTEST_SANDBOX": "1",
        }
        self._saved: dict[str, str | None] = {}
        self._active = False

    @property
    def real_roots(self) -> dict[str, Path]:
        return dict(self._real)

    def __enter__(self) -> Sandbox:
        if self._active:
            return self
        for key, value in self.env.items():
            self._saved[key] = os.environ.get(key)
            os.environ[key] = value
        self._active = True
        return self

    def __exit__(self, *exc: object) -> None:
        if self._active:
            for key, saved in self._saved.items():
                if saved is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = saved
            self._saved.clear()
            self._active = False
        self.cleanup()

    def cleanup(self) -> None:
        """Remove the temp root. Safe to call twice."""
        try:
            shutil.rmtree(self.root, ignore_errors=True)
        except OSError:
            pass
