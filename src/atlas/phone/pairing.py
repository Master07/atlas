"""Pairing codes: one-time, short-lived, never logged, guess-proof.

This module's one job is the pairing code a phone trades for its own
30-day session: 10 characters from a 32-character alphabet with no
look-alikes (50 bits), single use, valid five minutes, only one live at
a time, stored only as a hash in the phone store's file so the cockpit
and `atlas phone add` share it. Failed tries are counted together
(every request at the private name arrives from this computer, so
there is no per-device source to count): five failures in a minute, or
five on one code, withdraw the code and lock pairing for 15 minutes.
Every failure, lockout, pairing and sign-out note goes to the audit
log — without the code. Making a code and redeeming one both check
the shared door record (in `devices`, same file) inside their own
immediate transaction, and redemption also checks the code was made
under the door's current generation, so a code from before an `off`
can never trade afterwards.
"""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from .devices import (
    _insert_session_on,
    ensure_door_on,
    ensure_door_table_on,
    phone_db_path,
    restrict_phone_file,
)

ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # 32 chars, no I/O/0/1 look-alikes
CODE_LENGTH = 10
CODE_MINUTES = 5
LOCK_MINUTES = 15
FAILURES_PER_MINUTE = 5
FAILURES_PER_CODE = 5

# Security guard (rule 7): the guessing counter. Switching this off
# (no counting, no lock) makes the rule-7 tests fail.
GUARD_ENABLED = True

_lock = threading.Lock()


def _db_path(settings) -> Path:
    return phone_db_path(settings)


def _door_default_open(settings) -> bool:
    """First door row's value for a store made before the door record.

    Such a store has no door row yet; whether access was on is read
    from the manifest that already exists. Once a row exists it, not
    the manifest, decides — `off` closes it in its wipe transaction
    before the manifest goes, and `on` opens it only after the
    manifest and serve entry are in place.
    """
    try:
        from .access import is_phone_on

        return bool(is_phone_on(settings))
    except Exception:  # noqa: BLE001 - no manifest state means closed
        return False


@contextmanager
def _connect(settings, *, immediate: bool = False):
    path = _db_path(settings)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path, timeout=30)
    try:
        if immediate:
            # One conditional write across processes (§4.8): hold the
            # store's write lock for the whole read-and-change, so a
            # second process cannot count from the same starting point.
            conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS pairing_code "
            "(id INTEGER PRIMARY KEY CHECK (id = 1), code_hash TEXT, "
            "created_at REAL, expires_at REAL, failures INTEGER, "
            "generation INTEGER NOT NULL DEFAULT 0)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS pairing_guard "
            "(id INTEGER PRIMARY KEY CHECK (id = 1), window_start REAL, "
            "failures INTEGER, locked_until REAL)")
        ensure_door_table_on(conn)
        restrict_phone_file(path)
        yield conn
        conn.commit()
    finally:
        conn.close()


def _audit(settings, action: str, now: float) -> None:
    """One audit record for a pairing event. It must never hold the code."""
    try:
        from ..audit import write

        write(settings, {"ts": now, "tool": f"phone_pairing_{action}",
                         "verdict": action, "reason": "confirm"}, {})
    except Exception:  # noqa: BLE001 - auditing must not break pairing
        pass


def _code_hash(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


def create_code(settings, *, now: float, choice_fn=None) -> str:
    """Make the one live pairing code and return it (shown once, on the computer).

    It does: replace any live code, valid five minutes, stamp it
    with the door generation it was made under, and note the pairing
    in the audit log without the code. It refuses: while the shared
    door record is closed — checked inside the same immediate
    transaction that inserts the code, so an `add` paused while
    making its code (the injected `choice_fn`) inserts nothing if
    `off` finished in the pause. It must never: write the code to
    the audit log, a log file, or anywhere but the caller's one
    response.
    """
    pick = choice_fn or secrets.choice
    code = "".join(pick(ALPHABET) for _ in range(CODE_LENGTH))
    with _lock, _connect(settings, immediate=True) as conn:
        is_open, generation = ensure_door_on(
            conn, default_open=_door_default_open(settings))
        if not is_open or not _door_default_open(settings):
            raise ValueError(
                "Phone access is off. Turn it on on the computer, "
                "then add this phone again.")
        conn.execute(
            "INSERT OR REPLACE INTO pairing_code "
            "(id, code_hash, created_at, expires_at, failures, generation) "
            "VALUES (1, ?, ?, ?, 0, ?)",
            (_code_hash(code), now, now + CODE_MINUTES * 60, generation))
    _audit(settings, "created", now)
    return code


def _record_failure_on(conn, now: float) -> bool:
    """Count one failed try on an open transaction; True when now locked."""
    row = conn.execute(
        "SELECT window_start, failures, locked_until FROM pairing_guard WHERE id = 1").fetchone()
    window_start, failures, locked_until = row if row else (now, 0, 0.0)
    if now - (window_start or now) >= 60:
        window_start, failures = now, 0
    failures += 1
    code_row = conn.execute(
        "SELECT failures FROM pairing_code WHERE id = 1").fetchone()
    code_failures = (code_row[0] if code_row else 0) + 1
    if code_row:
        conn.execute("UPDATE pairing_code SET failures = ? WHERE id = 1",
                     (code_failures,))
    locked = False
    if failures >= FAILURES_PER_MINUTE or code_failures >= FAILURES_PER_CODE:
        locked_until = now + LOCK_MINUTES * 60
        locked = True
        if code_failures >= FAILURES_PER_CODE:
            conn.execute("DELETE FROM pairing_code WHERE id = 1")
    conn.execute(
        "INSERT OR REPLACE INTO pairing_guard (id, window_start, failures, locked_until) "
        "VALUES (1, ?, ?, ?)", (window_start, failures, locked_until))
    return locked


def _record_failure(settings, now: float) -> bool:
    """Count one failed try; True when pairing is now locked.

    Security guard (rule 7): five failures inside a minute, or five on
    the live code, withdraw the code and lock pairing for 15 minutes.
    """
    if not GUARD_ENABLED:
        return False
    with _lock, _connect(settings, immediate=True) as conn:
        return _record_failure_on(conn, now)


def delete_pending(settings) -> None:
    """Delete any pending pairing code and its guessing record.

    Turning phone access off now wipes these in the same transaction
    that closes the door (see `devices.close_door_and_wipe_on`); this
    helper remains for callers that only need the code gone.
    """
    with _lock, _connect(settings) as conn:
        conn.execute("DELETE FROM pairing_code")
        conn.execute("DELETE FROM pairing_guard")


def redeem_code(settings, code, name, *, now: float) -> str:
    """Trade a live code for a new phone session id (the phone cookie's value).

    It does: check the shared door record, the lock, the code's hash,
    its five minutes and that the code was made under the door's
    current generation, make the phone's session, and spend the code
    so it works once. It refuses: while the door is closed, while
    locked (even with the right code), after five minutes, after a
    new code was made, when the generation moved on (an `off` since
    the code was made), for a sixth phone, and for a bad name. It
    must never: log the code, or let two holders of one code both
    win — the door and generation check, the session and spending
    the code are one immediate store transaction.
    """
    if not isinstance(code, str) or len(code) > 64:
        raise ValueError("That code isn't right. Check it and try again.")

    # One immediate transaction for the whole trade: the door and
    # generation check, the lock and code checks, the new session
    # and spending the code. Two processes can't race it, and a
    # session made here is either inside this transaction or not
    # there at all — turning access off (door-closed wipe first,
    # then manifest, key and serve entry) can never leave one behind.
    session_id = None
    refusal = None
    failed = False
    locked = False
    with _lock, _connect(settings, immediate=True) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS phone_sessions "
            "(id_hash TEXT PRIMARY KEY, name TEXT NOT NULL, created_at REAL, "
            "last_used REAL, expires_at REAL)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS push_subscriptions "
            "(session_hash TEXT NOT NULL, endpoint TEXT NOT NULL, "
            "p256dh TEXT, auth TEXT, created_at REAL, "
            "PRIMARY KEY (session_hash, endpoint))")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS push_state "
            "(session_hash TEXT PRIMARY KEY, last_sent REAL)")
        door_open, door_generation = ensure_door_on(
            conn, default_open=_door_default_open(settings))
        if not door_open or not _door_default_open(settings):
            refusal = ("Phone access is off. Turn it on on the computer, "
                       "then add this phone again.")
        else:
            row = conn.execute(
                "SELECT locked_until FROM pairing_guard WHERE id = 1").fetchone()
            locked_until = row[0] if row else 0.0
            code_row = conn.execute(
                "SELECT code_hash, expires_at, generation FROM pairing_code "
                "WHERE id = 1").fetchone()
            code_generation = code_row[2] if code_row is not None else None
            if GUARD_ENABLED and locked_until and now < locked_until:
                refusal = ("Too many tries. Pairing is paused for 15 minutes; "
                           "make a new code on the computer after that.")
            elif code_row is not None and code_generation != door_generation:
                # Made before an `off` bumped the generation: dead
                # even though the door is open again.
                failed = True
                locked = _record_failure_on(conn, now) if GUARD_ENABLED else False
            elif not (code_row is not None and now < code_row[1]
                      and secrets.compare_digest(
                          _code_hash(code.strip().upper()), code_row[0])):
                failed = True
                locked = _record_failure_on(conn, now) if GUARD_ENABLED else False
            else:
                try:
                    session_id = _insert_session_on(conn, name, now=now)
                except ValueError as exc:  # a sixth phone, or a bad name
                    refusal = str(exc)
                else:
                    conn.execute(
                        "DELETE FROM pairing_code WHERE id = 1 AND code_hash = ?",
                        (code_row[0],))
                    conn.execute(
                        "INSERT OR REPLACE INTO pairing_guard "
                        "(id, window_start, failures, locked_until) "
                        "VALUES (1, ?, 0, 0)", (now,))
    if failed:
        _audit(settings, "lockout" if locked else "failed", now)
        raise ValueError("That code isn't right, or it has run out. "
                         "Make a new one on the computer and try again.")
    if refusal is not None:
        raise ValueError(refusal)
    _audit(settings, "paired", now)
    return session_id
