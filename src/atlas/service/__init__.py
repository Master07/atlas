"""`atlas service …`: Atlas as one background process, started at login
(phase 4c). `run` is the process the service manager starts; `install`,
`uninstall` and `status` manage its per-user service entry.
"""
from __future__ import annotations

from .common import (
    ALREADY_RUNNING,
    LABEL,
    ServiceError,
    cockpit_address,
    service_lock_held,
)
from .run import run_service

__all__ = [
    "ALREADY_RUNNING",
    "LABEL",
    "ServiceError",
    "cockpit_address",
    "run_service",
    "service_lock_held",
]
