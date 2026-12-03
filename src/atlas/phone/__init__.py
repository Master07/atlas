"""Atlas on your phone: the private link, phone sessions and empty push.

What this package offers (its whole stated interface — the cockpit and
the `atlas phone` commands use these names only):

- `tailnet` — the private-network seam (installed, signed in, private
  name, serve/funnel status, add/remove the one serve entry).
- `access` — phone access on/off, its record, status, and the undo.
- `devices` — stored phone sessions (hashed) and their subscriptions.
- `pairing` — one-time pairing codes and the guessing limit.
- `push` — VAPID keys, the endpoint allowlist and the empty push.

Rules the package keeps are in the README beside this file. The package
imports nothing from `atlas.interfaces`; the cockpit calls into it, so
the owner control process (E3b) can host the same package later.
"""
from __future__ import annotations

__all__ = ["tailnet", "access", "devices", "pairing", "push"]
