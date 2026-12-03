"""Stored phone sessions: one per phone, hashed, in the state folder.

This module's one job is the phone store: a SQLite file in the state
folder holding each phone's session by its SHA-256 hash (never the id
itself), its name, when it was added and last used, and when it ends
(30 days after pairing). Every check reads the file fresh and every
change is one conditional write, so a sign-out from a terminal reaches
a running cockpit on its next request (§4.8 in Build_Learnings.md), and
two store objects on one file agree. Push subscriptions live here too,
because they belong to a phone session and end with it.
"""
from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path

MAX_PHONES = 5
SESSION_DAYS = 30
NAME_MAX = 40
NAME_REFUSE_OVER = 200  # a longer "name" is not a name; refuse it at once


def phone_db_path(settings) -> Path:
    """The phone store's file, inside the state folder."""
    return Path(settings.state_dir) / "phone.db"


def restrict_phone_file(path) -> None:
    """Make a phone file owner-only where the system has owner bits.

    On POSIX the phone store and its record are owner-only (0600); on
    other systems the system's own rules apply and this does nothing.
    It must never: stop the caller when the bits cannot be set.
    """
    if os.name == "nt":
        return
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


# -- the shared door record (fix round 2, finding 2) ----------------------
# One row in the same database file: whether the phone door is open,
# and a generation number `off` bumps every time it closes. Pairing
# codes are stamped with the generation they were made under; turning
# off deletes every code in the same transaction that bumps the
# generation, so no code from before an `off` can trade afterwards.

DOOR_SQL = (
    "CREATE TABLE IF NOT EXISTS phone_door "
    "(id INTEGER PRIMARY KEY CHECK (id = 1), is_open INTEGER NOT NULL, "
    "generation INTEGER NOT NULL)")

_PAIRING_CODE_SQL = (
    "CREATE TABLE IF NOT EXISTS pairing_code "
    "(id INTEGER PRIMARY KEY CHECK (id = 1), code_hash TEXT, "
    "created_at REAL, expires_at REAL, failures INTEGER, "
    "generation INTEGER NOT NULL DEFAULT 0)")
_PAIRING_GUARD_SQL = (
    "CREATE TABLE IF NOT EXISTS pairing_guard "
    "(id INTEGER PRIMARY KEY CHECK (id = 1), window_start REAL, "
    "failures INTEGER, locked_until REAL)")
_SESSION_SQL = (
    "CREATE TABLE IF NOT EXISTS phone_sessions "
    "(id_hash TEXT PRIMARY KEY, name TEXT NOT NULL, created_at REAL, "
    "last_used REAL, expires_at REAL)")
_SUBSCRIPTION_SQL = (
    "CREATE TABLE IF NOT EXISTS push_subscriptions "
    "(session_hash TEXT NOT NULL, endpoint TEXT NOT NULL, "
    "p256dh TEXT, auth TEXT, created_at REAL, "
    "PRIMARY KEY (session_hash, endpoint))")
_PUSH_STATE_SQL = (
    "CREATE TABLE IF NOT EXISTS push_state "
    "(session_hash TEXT PRIMARY KEY, last_sent REAL)")


def ensure_door_table_on(conn) -> None:
    """Make the door table (and the tables `off` wipes) if missing."""
    conn.execute(DOOR_SQL)
    conn.execute(_SESSION_SQL)
    conn.execute(_SUBSCRIPTION_SQL)
    conn.execute(_PUSH_STATE_SQL)
    conn.execute(_PAIRING_CODE_SQL)
    conn.execute(_PAIRING_GUARD_SQL)
    columns = {row[1] for row in
               conn.execute("PRAGMA table_info(pairing_code)").fetchall()}
    if "generation" not in columns:
        conn.execute(
            "ALTER TABLE pairing_code "
            "ADD COLUMN generation INTEGER NOT NULL DEFAULT 0")


def ensure_door_on(conn, *, default_open: bool = False) -> tuple[bool, int]:
    """The door (open?, generation), making its row if there is none.

    `default_open` is only the first row's value, for stores made
    before the door record existed (a manifest already on disk):
    callers that know pass whether access was on then.
    """
    ensure_door_table_on(conn)
    row = conn.execute(
        "SELECT is_open, generation FROM phone_door WHERE id = 1").fetchone()
    if row is None:
        conn.execute(
            "INSERT INTO phone_door (id, is_open, generation) "
            "VALUES (1, ?, 0)", (1 if default_open else 0,))
        return (default_open, 0)
    return (bool(row[0]), int(row[1]))


def door_state_on(conn) -> tuple[bool, int]:
    """The door (open?, generation); a missing row is closed, gen 0."""
    ensure_door_table_on(conn)
    row = conn.execute(
        "SELECT is_open, generation FROM phone_door WHERE id = 1").fetchone()
    if row is None:
        return (False, 0)
    return (bool(row[0]), int(row[1]))


def stored_door_state(path) -> tuple[bool, int] | None:
    """The stored door (open?, generation), read without changing anything.

    Returns None when there is no store file, no door table or no
    door row yet — the store predates the door record, so callers
    fall back to their other records. It must never: create the
    file, a table or a row.
    """
    p = Path(path)
    if not p.exists():
        return None
    try:
        conn = sqlite3.connect(f"{p.resolve().as_uri()}?mode=ro",
                               uri=True, timeout=1)
        try:
            row = conn.execute(
                "SELECT is_open, generation FROM phone_door "
                "WHERE id = 1").fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return None
    if row is None:
        return None
    return (bool(row[0]), int(row[1]))


def open_door_on(conn) -> int:
    """Open the door on an open transaction; returns its generation.

    Opening a closed door wipes whatever the close left behind —
    pending codes, guessing records, phone sessions, subscriptions
    and push records — and moves to a fresh generation, so nothing
    from before the close can be used again. Opening a door that is
    already open keeps live phones but drops a pending code stamped
    under an older generation.
    """
    is_open, generation = ensure_door_on(conn)
    if not is_open:
        conn.execute("DELETE FROM pairing_code")
        conn.execute("DELETE FROM pairing_guard")
        conn.execute("DELETE FROM phone_sessions")
        conn.execute("DELETE FROM push_subscriptions")
        conn.execute("DELETE FROM push_state")
        generation += 1
        conn.execute(
            "UPDATE phone_door SET is_open = 1, generation = ? WHERE id = 1",
            (generation,))
        return generation
    conn.execute(
        "DELETE FROM pairing_code WHERE generation != ?", (generation,))
    conn.execute("UPDATE phone_door SET is_open = 1 WHERE id = 1")
    return generation


def close_door_and_wipe_on(conn) -> int:
    """Close the door, bump its generation, and wipe all pairing state.

    Runs on the caller's immediate transaction: the door flag, the
    generation bump and every deletion (pending code, guessing
    record, phone sessions, subscriptions, push records) commit or
    fail together. Returns how many phone sessions were ended.
    """
    ensure_door_table_on(conn)
    _is_open, generation = ensure_door_on(conn)
    count = conn.execute(
        "SELECT COUNT(*) FROM phone_sessions").fetchone()[0]
    conn.execute(
        "UPDATE phone_door SET is_open = 0, generation = ? WHERE id = 1",
        (generation + 1,))
    conn.execute("DELETE FROM pairing_code")
    conn.execute("DELETE FROM pairing_guard")
    conn.execute("DELETE FROM phone_sessions")
    conn.execute("DELETE FROM push_subscriptions")
    conn.execute("DELETE FROM push_state")
    return int(count)


def format_when(ts: float | None) -> str:
    """A moment for a status line, in plain words."""
    return time.strftime("%d %b %Y, %H:%M", time.localtime(ts)) if ts else "unknown"


def _hash(session_id: str) -> str:
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()


def clean_name(name) -> str:
    """The stored phone name: plain text, cut to 40 characters.

    It refuses: a name over 200 characters, or one that isn't text.
    It must never: keep a control character another program could read
    as a new line or field.
    """
    if not isinstance(name, str):
        raise ValueError("Give the phone a name, in a few words.")
    if len(name) > NAME_REFUSE_OVER:
        raise ValueError("That name is too long. Give the phone a short name.")
    cleaned = "".join(c for c in name if ord(c) >= 0x20 and ord(c) != 0x7F).strip()
    return (cleaned or "Phone")[:NAME_MAX]


def _prune_expired_on(conn, now: float) -> None:
    """Drop expired sessions with their subscriptions and push records.

    Runs on the caller's connection, inside its transaction, so the
    five-phone cap, the name check, pairing and pushing only ever see
    live phones.
    """
    conn.execute(
        "DELETE FROM push_subscriptions WHERE session_hash IN "
        "(SELECT id_hash FROM phone_sessions WHERE expires_at <= ?)", (now,))
    conn.execute(
        "DELETE FROM push_state WHERE session_hash IN "
        "(SELECT id_hash FROM phone_sessions WHERE expires_at <= ?)", (now,))
    conn.execute("DELETE FROM phone_sessions WHERE expires_at <= ?", (now,))


def _insert_session_on(conn, name, *, now: float,
                       session_id: str | None = None) -> str:
    """Insert one phone session on an open immediate transaction.

    Expired phones are pruned first, so they never block the name
    check or the five-phone cap. Returns the session id (shown once);
    only its SHA-256 is stored.
    """
    cleaned = clean_name(name)
    sid = session_id or secrets.token_urlsafe(32)
    _prune_expired_on(conn, now)
    if conn.execute("SELECT 1 FROM phone_sessions WHERE name = ?",
                    (cleaned,)).fetchone():
        raise ValueError(
            "A phone with that name is already signed in. Give this "
            "phone a different name, so signing one out by name only "
            "signs out one phone.")
    count = conn.execute("SELECT COUNT(*) FROM phone_sessions").fetchone()[0]
    if count >= MAX_PHONES:
        raise ValueError(
            "Five phones are already signed in. Sign one out first, "
            "in Settings → Phone access or with `atlas phone remove`.")
    conn.execute(
        "INSERT INTO phone_sessions (id_hash, name, created_at, last_used, expires_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (_hash(sid), cleaned, now, now, now + SESSION_DAYS * 24 * 3600))
    return sid


class PhoneStore:
    """Phone sessions and subscriptions in one SQLite file.

    It does: create, check, list and end phone sessions, and keep each
    session's push subscriptions with it. It refuses: a sixth phone
    while five are signed in, and a name that isn't a short name. It
    must never: store a session id in plain text, or let one phone's
    sign-out touch another phone.
    """

    def __init__(self, path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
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
            conn.execute(DOOR_SQL)
        restrict_phone_file(self.path)

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(self.path, timeout=30)
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    # -- the shared door record ------------------------------------------

    def door_state(self) -> tuple[bool, int]:
        """(door open?, generation), read fresh from the file."""
        with self._lock, self._connect() as conn:
            return door_state_on(conn)

    def open_door(self) -> int:
        """Open the door in one immediate transaction; returns generation."""
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            return open_door_on(conn)

    def close_door_and_wipe(self) -> int:
        """Close the door, bump generation, wipe all pairing state.

        One immediate transaction, so nothing it ends can be remade
        behind the closed door by a caller that checked earlier.
        Returns how many phone sessions were ended.
        """
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            return close_door_and_wipe_on(conn)

    # -- sessions ---------------------------------------------------------

    def count(self) -> int:
        with self._lock, self._connect() as conn:
            return conn.execute("SELECT COUNT(*) FROM phone_sessions").fetchone()[0]

    def create_session(self, name, *, now: float,
                       session_id: str | None = None) -> str:
        """Pair a phone: store its session hashed, return the id once.

        The id is random (32 bytes of entropy) and only its SHA-256 is
        stored. It refuses: a sixth phone, and a bad name (see
        `clean_name`). The count check and the insert are one immediate
        transaction, so two processes can't both become the fifth phone.
        """
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            return _insert_session_on(conn, name, now=now, session_id=session_id)

    def validate_session(self, session_id, *, now: float) -> dict | None:
        """The phone record for a live session id, else None.

        Reads the file fresh (a sign-out elsewhere is honoured on this
        check), drops an expired session with one conditional delete,
        and notes this use. It must never: accept an expired or signed-
        out session.
        """
        if not isinstance(session_id, str) or not session_id:
            return None
        digest = _hash(session_id)
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT name, created_at, last_used, expires_at FROM phone_sessions "
                "WHERE id_hash = ?", (digest,)).fetchone()
            if row is None:
                return None
            name, created, _used, expires = row
            if now >= expires:
                conn.execute("DELETE FROM phone_sessions WHERE id_hash = ?", (digest,))
                conn.execute("DELETE FROM push_subscriptions WHERE session_hash = ?", (digest,))
                conn.execute("DELETE FROM push_state WHERE session_hash = ?", (digest,))
                return None
            conn.execute("UPDATE phone_sessions SET last_used = ? WHERE id_hash = ?",
                         (now, digest))
            return {"name": name, "created_at": created, "last_used": now,
                    "expires_at": expires, "id_hash": digest}

    def prune_expired(self, now: float) -> None:
        """Drop every expired session, with its subscriptions and push records.

        Uses the caller's clock, so a phone that quietly ran out never
        keeps a slot, a subscription or a push record behind.
        """
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            _prune_expired_on(conn, now)

    def list_phones(self, now: float | None = None) -> list[dict]:
        """Every signed-in phone: name, added, last used. No session id.

        With a clock, expired phones are pruned first and never listed.
        """
        if now is not None:
            self.prune_expired(now)
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT name, created_at, last_used, expires_at FROM phone_sessions "
                "ORDER BY created_at").fetchall()
        return [{"name": r[0], "created_at": r[1], "last_used": r[2],
                 "expires_at": r[3]} for r in rows]

    def revoke_by_name(self, name: str) -> int:
        """Sign out every phone with this exact name. Returns how many.

        One conditional delete per phone, with its push subscriptions:
        signing out one phone leaves the others signed in.
        """
        cleaned = clean_name(name) if isinstance(name, str) else name
        with self._lock, self._connect() as conn:
            hashes = [r[0] for r in conn.execute(
                "SELECT id_hash FROM phone_sessions WHERE name = ?",
                (cleaned,)).fetchall()]
            for digest in hashes:
                conn.execute("DELETE FROM phone_sessions WHERE id_hash = ?", (digest,))
                conn.execute("DELETE FROM push_subscriptions WHERE session_hash = ?", (digest,))
                conn.execute("DELETE FROM push_state WHERE session_hash = ?", (digest,))
        return len(hashes)

    def revoke_session(self, session_id: str) -> bool:
        """Sign out the phone holding this session id (and its push)."""
        if not isinstance(session_id, str) or not session_id:
            return False
        digest = _hash(session_id)
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM phone_sessions WHERE id_hash = ?", (digest,))
            conn.execute("DELETE FROM push_subscriptions WHERE session_hash = ?", (digest,))
            conn.execute("DELETE FROM push_state WHERE session_hash = ?", (digest,))
        return cur.rowcount > 0

    def revoke_all(self) -> None:
        """Sign out every phone and drop every subscription (phone off)."""
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM phone_sessions")
            conn.execute("DELETE FROM push_subscriptions")
            conn.execute("DELETE FROM push_state")

    # -- push subscriptions (kept with their session) ----------------------

    def add_subscription(self, session_id: str, endpoint: str,
                         p256dh: str, auth: str, *, now: float) -> None:
        """Attach a push subscription to a phone session.

        It refuses: a session that is not signed in, or that has run
        out — a subscription may never outlive the phone it belongs to.
        """
        digest = _hash(session_id) if isinstance(session_id, str) else ""
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT expires_at FROM phone_sessions WHERE id_hash = ?",
                (digest,)).fetchone()
            if row is None or now >= row[0]:
                if row is not None:
                    conn.execute("DELETE FROM phone_sessions WHERE id_hash = ?", (digest,))
                    conn.execute("DELETE FROM push_subscriptions WHERE session_hash = ?", (digest,))
                    conn.execute("DELETE FROM push_state WHERE session_hash = ?", (digest,))
                raise ValueError("Pair this phone first.")
            conn.execute(
                "INSERT OR REPLACE INTO push_subscriptions "
                "(session_hash, endpoint, p256dh, auth, created_at) VALUES (?, ?, ?, ?, ?)",
                (digest, endpoint, p256dh, auth, now))

    def subscriptions(self) -> list[dict]:
        """Every subscription, with the hash (never the id) of its phone."""
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT session_hash, endpoint, p256dh, auth FROM push_subscriptions").fetchall()
        return [{"session_hash": r[0], "endpoint": r[1], "p256dh": r[2],
                 "auth": r[3]} for r in rows]

    def delete_subscription(self, endpoint: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("DELETE FROM push_subscriptions WHERE endpoint = ?", (endpoint,))

    def last_push_at(self, session_hash: str) -> float | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT last_sent FROM push_state WHERE session_hash = ?",
                               (session_hash,)).fetchone()
        return row[0] if row else None

    def mark_pushed(self, session_hash: str, now: float) -> None:
        with self._lock, self._connect() as conn:
            conn.execute("INSERT OR REPLACE INTO push_state (session_hash, last_sent) "
                         "VALUES (?, ?)", (session_hash, now))
