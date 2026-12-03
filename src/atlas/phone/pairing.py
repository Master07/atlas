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
log — without the code.
"""
from __future__ import annotations

import hashlib
import secrets
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from .devices import _insert_session_on, phone_db_path, restrict_phone_file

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
            "created_at REAL, expires_at REAL, failures INTEGER)")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS pairing_guard "
            "(id INTEGER PRIMARY KEY CHECK (id = 1), window_start REAL, "
            "failures INTEGER, locked_until REAL)")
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

    It does: replace any live code, valid five minutes, and note the
    pairing in the audit log without the code. It must never: write the
    code to the audit log, a log file, or anywhere but the caller's
    one response.
    """
    pick = choice_fn or secrets.choice
    code = "".join(pick(ALPHABET) for _ in range(CODE_LENGTH))
    with _lock, _connect(settings) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO pairing_code (id, code_hash, created_at, expires_at, failures) "
            "VALUES (1, ?, ?, ?, 0)",
            (_code_hash(code), now, now + CODE_MINUTES * 60))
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

    Turning phone access off calls this after closing the door, so a
    code made before `off` can never be redeemed afterwards — not even
    if access is turned back on within its five minutes.
    """
    with _lock, _connect(settings) as conn:
        conn.execute("DELETE FROM pairing_code")
        conn.execute("DELETE FROM pairing_guard")


def redeem_code(settings, code, name, *, now: float) -> str:
    """Trade a live code for a new phone session id (the phone cookie's value).

    It does: check the lock, the code's hash and its five minutes, make
    the phone's session, and spend the code so it works once. It
    refuses: while phone access is off, while locked (even with the
    right code), after five minutes, after a new code was made, for a
    sixth phone, and for a bad name. It must never: log the code, or
    let two holders of one code both win — the door check, the session
    and spending the code are one immediate store transaction.
    """
    if not isinstance(code, str) or len(code) > 64:
        raise ValueError("That code isn't right. Check it and try again.")
    from .access import is_phone_on

    # One immediate transaction for the whole trade: the door check,
    # the lock and code checks, the new session and spending the code.
    # Two processes can't race it, and a session made here is either
    # inside this transaction or not there at all — turning access off
    # (door first, then every session) can never leave one behind.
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
        if not is_phone_on(settings):
            refusal = ("Phone access is off. Turn it on on the computer, "
                       "then add this phone again.")
        else:
            row = conn.execute(
                "SELECT locked_until FROM pairing_guard WHERE id = 1").fetchone()
            locked_until = row[0] if row else 0.0
            code_row = conn.execute(
                "SELECT code_hash, expires_at FROM pairing_code WHERE id = 1").fetchone()
            if GUARD_ENABLED and locked_until and now < locked_until:
                refusal = ("Too many tries. Pairing is paused for 15 minutes; "
                           "make a new code on the computer after that.")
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
