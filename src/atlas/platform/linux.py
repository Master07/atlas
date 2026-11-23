from __future__ import annotations

from .base import BasePlatform


class LinuxPlatform(BasePlatform):
    """Best-effort Linux support; deny packs match the shared cross-platform set."""

    name = "linux"
