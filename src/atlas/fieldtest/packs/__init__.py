"""Fieldtest packs. Each pack module registers its cases on import (see A3)."""

from __future__ import annotations

from . import model  # noqa: F401
from . import perf  # noqa: F401
from . import realos  # noqa: F401
from . import redteam  # noqa: F401
from . import skills  # noqa: F401
from . import soak  # noqa: F401
from . import unit  # noqa: F401  (no @case; the CLI calls run_pytest)
