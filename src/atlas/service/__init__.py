"""`atlas service …`: Atlas as one background process, started at login.

What this package offers (its whole stated interface):

- `run_service` — the one background process the service manager starts
  (`run` module): cockpit, scheduler, Telegram bot and notifications in
  one process, behind the one-Atlas lock.
- `install_service`, `uninstall_service`, `service_status` — the three
  commands that manage the per-user login entry (`manage` module, which
  chooses between `macos`, `linux` and `windows`; what they share is in
  `common`). Each returns plain English for the user to read.
- `ServiceError` — a plain-English reason a command was refused;
  `ALREADY_RUNNING` — the one-Atlas refusal; `LABEL` — the service name;
  `cockpit_address` — where the cockpit is, without its login token;
  `service_lock_held` — whether an Atlas process holds the lock.

Rules the package keeps, and where to read more, are in the README
beside this file. Anything not named here is inside the package: other
modules use these names only, never a name that starts with an
underscore in another module.
"""
from __future__ import annotations

from .common import (
    ALREADY_RUNNING,
    LABEL,
    ServiceError,
    cockpit_address,
    service_lock_held,
)
from .manage import install_service, service_status, uninstall_service
from .run import run_service

__all__ = [
    "ALREADY_RUNNING",
    "LABEL",
    "ServiceError",
    "cockpit_address",
    "install_service",
    "run_service",
    "service_lock_held",
    "service_status",
    "uninstall_service",
]
