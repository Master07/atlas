"""Platform layer: the single place Atlas talks to the host OS.

``current()`` returns a cached :class:`Platform` chosen by ``sys.platform``, or by the
``ATLAS_PLATFORM`` env var (``darwin`` | ``win32`` | ``linux``) so tests can exercise a
non-host pack. Tools call ``current()`` instead of shelling out to OS features directly.
"""

from __future__ import annotations

import os
import sys

from .base import (
    ALL_PLATFORMS,
    COMMON_DANGEROUS,
    COMMON_DENY,
    BasePlatform,
    Platform,
    PolicyError,
    normpath,
)
from .linux import LinuxPlatform
from .macos import MacOSPlatform
from .windows import WindowsPlatform

_FACTORIES = {
    "darwin": MacOSPlatform,
    "win32": WindowsPlatform,
    "linux": LinuxPlatform,
}
_cache: dict[str, Platform] = {}

__all__ = [
    "ALL_PLATFORMS",
    "COMMON_DANGEROUS",
    "COMMON_DENY",
    "BasePlatform",
    "LinuxPlatform",
    "MacOSPlatform",
    "Platform",
    "PolicyError",
    "WindowsPlatform",
    "current",
    "normpath",
]


def _host_name() -> str:
    if sys.platform.startswith("darwin"):
        return "darwin"
    if sys.platform.startswith("win"):
        return "win32"
    return "linux"


def current() -> Platform:
    """The active platform, cached per resolved name (so ATLAS_PLATFORM can switch)."""
    name = os.environ.get("ATLAS_PLATFORM", "").strip() or _host_name()
    factory = _FACTORIES.get(name, LinuxPlatform)
    if name not in _cache:
        _cache[name] = factory()
    return _cache[name]
